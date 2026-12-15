use seal_core::model::{StepKind, StepStatus};
use seal_core::protocol::{ProtocolDirective, parse_protocol_line};
use seal_store::{SealStore, StoreError};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ExecOptions {
    pub name: String,
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub timeout_secs: Option<u64>,
    pub echo: bool,
    pub correlation: Value,
}

#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub step_id: String,
    pub status: StepStatus,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
    pub directives_applied: usize,
}

enum StreamMsg {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

fn apply_directive(
    store: &SealStore,
    run_id: &str,
    step_id: &str,
    directive: ProtocolDirective,
) -> Result<(), StoreError> {
    match directive {
        ProtocolDirective::Progress { msg } => {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "[seal] {msg}");
            let _ = err.flush();
            store.append_event(
                run_id,
                Some(step_id),
                "progress",
                "protocol",
                &serde_json::json!({"msg": msg}),
                &Value::Object(Default::default()),
            )?;
        }
        ProtocolDirective::Env { summary } => {
            store.update_env_summary(run_id, &summary)?;
            store.append_event(
                run_id,
                Some(step_id),
                "env.updated",
                "protocol",
                &serde_json::json!({"summary": summary}),
                &Value::Object(Default::default()),
            )?;
        }
        ProtocolDirective::Flag {
            code,
            severity,
            msg,
            evidence,
            source,
        } => {
            let rf = store.add_red_flag(
                run_id,
                Some(step_id),
                &code,
                severity,
                &msg,
                &evidence,
                &source,
            )?;
            let mut err = std::io::stderr().lock();
            let tag = if rf.allowed_by_spec {
                "ALLOWED"
            } else {
                rf.severity.as_str()
            };
            let _ = writeln!(err, "[seal][flag:{tag}] {code}: {msg}");
            let _ = err.flush();
        }
        ProtocolDirective::Link { kind, label, url } => {
            store.add_link(run_id, &kind, &label, &url)?;
        }
        ProtocolDirective::Artifact {
            path,
            name,
            kind,
            media_type,
            correlation,
        } => {
            let p = Path::new(&path);
            if p.is_file() {
                store.add_artifact_from_file(
                    run_id,
                    Some(step_id),
                    p,
                    name.as_deref(),
                    &kind,
                    media_type.as_deref(),
                    &correlation,
                )?;
            } else {
                store.append_event(
                    run_id,
                    Some(step_id),
                    "protocol.warning",
                    "protocol",
                    &serde_json::json!({"msg": format!("artifact path not found: {path}")}),
                    &Value::Object(Default::default()),
                )?;
            }
        }
        ProtocolDirective::Assert {
            criterion,
            status,
            actual,
            evaluator,
            source,
            details,
        } => {
            store.record_assertion(
                run_id,
                &criterion,
                &actual,
                status,
                evaluator,
                source.as_deref(),
                details.as_ref(),
            )?;
        }
        ProtocolDirective::Event {
            event_type,
            payload,
            source,
            correlation,
        } => {
            store.append_event(
                run_id,
                Some(step_id),
                &event_type,
                &source,
                &payload,
                &correlation,
            )?;
        }
    }
    Ok(())
}

pub fn run_exec(
    store: &SealStore,
    run_id: &str,
    opts: ExecOptions,
) -> Result<ExecOutcome, StoreError> {
    if opts.argv.is_empty() {
        return Err(StoreError::Invalid(
            "exec requires a command after --".into(),
        ));
    }
    let cwd_str = opts
        .cwd
        .as_ref()
        .map(|p| p.display().to_string())
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.display().to_string())
        });

    let step = store.start_step(
        run_id,
        &opts.name,
        StepKind::Exec,
        &opts.argv,
        cwd_str.as_deref(),
        &opts.correlation,
    )?;

    let mut cmd = Command::new(&opts.argv[0]);
    cmd.args(&opts.argv[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("SEAL_RUN_ID", run_id)
        .env("SEAL_STEP_ID", &step.id)
        .env("SEAL_HOME", store.home());
    if let Some(dir) = &opts.cwd {
        cmd.current_dir(dir);
    }

    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            let msg = format!("failed to spawn '{}': {err}\n", opts.argv[0]);
            let _ = store.finish_step(
                &step.id,
                StepStatus::Failed,
                Some(127),
                &[],
                msg.as_bytes(),
                started.elapsed().as_millis() as i64,
            );
            return Err(StoreError::Io(err));
        }
    };

    let stdout_pipe = child.stdout.take().expect("piped stdout");
    let stderr_pipe = child.stderr.take().expect("piped stderr");

    let (tx, rx) = mpsc::channel::<StreamMsg>();
    let tx_out = tx.clone();
    let out_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stdout_pipe);
        let mut buf = Vec::new();
        while let Ok(n) = reader.read_until(b'\n', &mut buf) {
            if n == 0 {
                break;
            }
            let _ = tx_out.send(StreamMsg::Stdout(std::mem::take(&mut buf)));
        }
    });

    let err_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stderr_pipe);
        let mut buf = Vec::new();
        while let Ok(n) = reader.read_until(b'\n', &mut buf) {
            if n == 0 {
                break;
            }
            let _ = tx.send(StreamMsg::Stderr(std::mem::take(&mut buf)));
        }
    });

    let deadline = opts.timeout_secs.map(|s| started + Duration::from_secs(s));
    let mut stdout_acc = Vec::new();
    let mut stderr_acc = Vec::new();
    let mut directives_applied = 0usize;
    let mut timed_out = false;
    let mut exit_code: Option<i32> = None;

    let mut process_line = |is_stdout: bool, line_bytes: Vec<u8>| {
        let text = String::from_utf8_lossy(&line_bytes);
        if let Some(parsed) = parse_protocol_line(&text) {
            match parsed {
                Ok(dir) => {
                    if apply_directive(store, run_id, &step.id, dir).is_ok() {
                        directives_applied += 1;
                    }
                }
                Err(e) => {
                    let _ = store.append_event(
                        run_id,
                        Some(&step.id),
                        "protocol.parse_error",
                        "protocol",
                        &serde_json::json!({"line": text.trim(), "error": e}),
                        &Value::Object(Default::default()),
                    );
                }
            }
        } else if opts.echo {
            if is_stdout {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(&line_bytes);
                let _ = out.flush();
            } else {
                let mut err = std::io::stderr().lock();
                let _ = err.write_all(&line_bytes);
                let _ = err.flush();
            }
        }

        if is_stdout {
            stdout_acc.extend_from_slice(&line_bytes);
        } else {
            stderr_acc.extend_from_slice(&line_bytes);
        }
    };

    loop {
        while let Ok(msg) = rx.try_recv() {
            match msg {
                StreamMsg::Stdout(b) => process_line(true, b),
                StreamMsg::Stderr(b) => process_line(false, b),
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    exit_code = Some(124);
                    break;
                }
                match rx.recv_timeout(Duration::from_millis(40)) {
                    Ok(StreamMsg::Stdout(b)) => process_line(true, b),
                    Ok(StreamMsg::Stderr(b)) => process_line(false, b),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {}
                }
            }
            Err(_) => break,
        }
    }

    let _ = out_handle.join();
    let _ = err_handle.join();
    while let Ok(msg) = rx.try_recv() {
        match msg {
            StreamMsg::Stdout(b) => process_line(true, b),
            StreamMsg::Stderr(b) => process_line(false, b),
        }
    }

    let duration_ms = started.elapsed().as_millis() as i64;
    let status = if timed_out {
        StepStatus::Timeout
    } else if exit_code == Some(0) {
        StepStatus::Passed
    } else {
        StepStatus::Failed
    };

    store.finish_step(
        &step.id,
        status,
        exit_code,
        &stdout_acc,
        &stderr_acc,
        duration_ms,
    )?;

    Ok(ExecOutcome {
        step_id: step.id,
        status,
        exit_code,
        duration_ms,
        directives_applied,
    })
}
