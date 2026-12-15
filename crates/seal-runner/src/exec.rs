use seal_core::model::{RedFlagSeverity, StepKind, StepStatus, new_token};
use seal_core::protocol::{ProtocolDirective, parse_protocol_line};
use seal_store::{SealStore, StoreError, StreamSource};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const TERM_GRACE: Duration = Duration::from_secs(3);
const OUTPUT_DRAIN_GRACE: Duration = Duration::from_secs(2);
const CHANNEL_CAPACITY: usize = 1024;
const MAX_LINES_PER_TICK: usize = 256;

static INTERRUPTED: AtomicI32 = AtomicI32::new(0);
static SIGNAL_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
pub struct ExecOptions {
    pub name: String,
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub timeout_secs: Option<u64>,
    pub echo: bool,
    pub correlation: Value,
    pub expect_exit: i32,
    pub allow_fail: bool,
    pub interactive: bool,
}

impl ExecOptions {
    pub fn new(name: impl Into<String>, argv: Vec<String>) -> Self {
        Self {
            name: name.into(),
            argv,
            cwd: None,
            timeout_secs: None,
            echo: true,
            correlation: Value::Object(Default::default()),
            expect_exit: 0,
            allow_fail: false,
            interactive: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub step_id: String,
    pub status: StepStatus,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
    pub directives_applied: usize,
    pub directives_rejected: usize,
    pub directives_failed: usize,
    pub interrupted_by: Option<i32>,
    pub output_detached: bool,
}

enum StreamMsg {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Done,
}

struct DirectiveContext<'a> {
    store: &'a SealStore,
    run_id: &'a str,
    step_id: &'a str,
}

fn apply_directive(
    ctx: &DirectiveContext<'_>,
    directive: ProtocolDirective,
) -> Result<(), StoreError> {
    let DirectiveContext {
        store,
        run_id,
        step_id,
    } = *ctx;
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
                &json!({"msg": msg}),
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
                &json!({"summary": summary}),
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
                    &json!({"msg": format!("artifact path not found: {path}")}),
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
                Some(source.as_deref().unwrap_or("protocol")),
                details.as_ref(),
                Some(step_id),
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

extern "C" fn record_signal(sig: i32) {
    INTERRUPTED.store(sig, Ordering::SeqCst);
}

struct SignalGuard {
    _lock: MutexGuard<'static, ()>,
    #[cfg(unix)]
    previous: Vec<(i32, libc::sigaction)>,
}

impl SignalGuard {
    fn install() -> Self {
        let lock = SIGNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        INTERRUPTED.store(0, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let mut previous = Vec::new();
            for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                unsafe {
                    let mut current: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(sig, std::ptr::null(), &mut current) != 0 {
                        continue;
                    }
                    if current.sa_sigaction == libc::SIG_IGN {
                        continue;
                    }
                    let mut handler: libc::sigaction = std::mem::zeroed();
                    handler.sa_sigaction =
                        record_signal as extern "C" fn(i32) as libc::sighandler_t;
                    libc::sigemptyset(&mut handler.sa_mask);
                    handler.sa_flags = 0;
                    let mut old: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(sig, &handler, &mut old) == 0 {
                        previous.push((sig, old));
                    }
                }
            }
            Self {
                _lock: lock,
                previous,
            }
        }
        #[cfg(not(unix))]
        {
            Self { _lock: lock }
        }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        for (sig, old) in &self.previous {
            unsafe {
                libc::sigaction(*sig, old, std::ptr::null_mut());
            }
        }
    }
}

fn signal_group(child: &mut Child, own_group: bool, sig: i32) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        let rc = if own_group {
            unsafe { libc::killpg(pid, sig) }
        } else {
            unsafe { libc::kill(pid, sig) }
        };
        if rc != 0 && sig == libc::SIGKILL {
            let _ = child.kill();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (own_group, sig);
        let _ = child.kill();
    }
}

fn terminate(child: &mut Child, own_group: bool) -> Option<std::process::ExitStatus> {
    #[cfg(unix)]
    signal_group(child, own_group, libc::SIGTERM);
    #[cfg(not(unix))]
    signal_group(child, own_group, 15);
    let deadline = Instant::now() + TERM_GRACE;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            #[cfg(unix)]
            if own_group {
                signal_group(child, own_group, libc::SIGKILL);
            }
            return Some(status);
        }
        thread::sleep(Duration::from_millis(50));
    }
    #[cfg(unix)]
    signal_group(child, own_group, libc::SIGKILL);
    #[cfg(not(unix))]
    signal_group(child, own_group, 9);
    child.wait().ok()
}

fn spawn_reader<R: std::io::Read + Send + 'static>(
    pipe: R,
    tx: mpsc::SyncSender<StreamMsg>,
    is_stdout: bool,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut buf = Vec::new();
        while let Ok(n) = reader.read_until(b'\n', &mut buf) {
            if n == 0 {
                break;
            }
            let chunk = std::mem::take(&mut buf);
            let msg = if is_stdout {
                StreamMsg::Stdout(chunk)
            } else {
                StreamMsg::Stderr(chunk)
            };
            if tx.send(msg).is_err() {
                return;
            }
        }
        let _ = tx.send(StreamMsg::Done);
    })
}

fn record_exec_flag(
    store: &SealStore,
    run_id: &str,
    step_id: &str,
    code: &str,
    allow_fail: bool,
    msg: String,
    evidence: Value,
) {
    let severity = if allow_fail {
        RedFlagSeverity::Warning
    } else {
        RedFlagSeverity::Blocker
    };
    if let Ok(rf) = store.add_red_flag(
        run_id,
        Some(step_id),
        code,
        severity,
        &msg,
        &evidence,
        "seal",
    ) {
        let tag = if rf.allowed_by_spec {
            "ALLOWED"
        } else {
            rf.severity.as_str()
        };
        eprintln!("[seal][flag:{tag}] {code}: {msg}");
    }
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

    let token = new_token();
    let step = store.start_step(
        run_id,
        &opts.name,
        StepKind::Exec,
        &opts.argv,
        cwd_str.as_deref(),
        &opts.correlation,
        Some(&token),
    )?;

    let own_group = cfg!(unix) && !opts.interactive;
    let mut cmd = Command::new(&opts.argv[0]);
    cmd.args(&opts.argv[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("SEAL_RUN_ID", run_id)
        .env("SEAL_STEP_ID", &step.id)
        .env("SEAL_STEP_TOKEN", &token)
        .env("SEAL_HOME", store.home());
    if opts.interactive {
        cmd.stdin(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null());
    }
    #[cfg(unix)]
    if own_group {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    if let Some(dir) = &opts.cwd {
        cmd.current_dir(dir);
    }

    let guard = SignalGuard::install();
    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            let msg = format!("failed to spawn '{}': {err}\n", opts.argv[0]);
            let _ = store.finish_step(
                &step.id,
                StepStatus::Failed,
                Some(127),
                StreamSource::Bytes(&[]),
                StreamSource::Bytes(msg.as_bytes()),
                started.elapsed().as_millis() as i64,
            );
            record_exec_flag(
                store,
                run_id,
                &step.id,
                "exec_spawn_failed",
                opts.allow_fail,
                format!("step '{}' could not start: {err}", opts.name),
                json!({"step": opts.name, "argv0": opts.argv[0]}),
            );
            return Err(StoreError::Io(err));
        }
    };

    let stdout_path = store.new_tmp_path(&format!("{}.stdout", step.id));
    let stderr_path = store.new_tmp_path(&format!("{}.stderr", step.id));
    let mut stdout_file = BufWriter::new(File::create(&stdout_path)?);
    let mut stderr_file = BufWriter::new(File::create(&stderr_path)?);

    let (tx, rx) = mpsc::sync_channel::<StreamMsg>(CHANNEL_CAPACITY);
    let out_handle = spawn_reader(child.stdout.take().expect("piped stdout"), tx.clone(), true);
    let err_handle = spawn_reader(child.stderr.take().expect("piped stderr"), tx, false);

    let deadline = opts.timeout_secs.map(|s| started + Duration::from_secs(s));
    let ctx = DirectiveContext {
        store,
        run_id,
        step_id: &step.id,
    };
    let mut directives_applied = 0usize;
    let mut directives_rejected = 0usize;
    let mut directives_failed = 0usize;
    let mut untrusted_flagged = false;
    let mut timed_out = false;
    let mut interrupted_by: Option<i32> = None;
    let mut exit_code: Option<i32> = None;
    let mut readers_done = 0usize;

    let mut process_line = |is_stdout: bool, line_bytes: Vec<u8>| {
        let text = String::from_utf8_lossy(&line_bytes);
        if let Some(parsed) = parse_protocol_line(&text) {
            let trusted = parsed.is_trusted(&token);
            let sanitized_line = text.trim().replace(&token, "[STEP_TOKEN]");
            match parsed.directive {
                Ok(ProtocolDirective::Assert { .. }) if !trusted => {
                    directives_rejected += 1;
                    let _ = store.append_event(
                        run_id,
                        Some(&step.id),
                        "protocol.rejected",
                        "seal",
                        &json!({
                            "reason": "assert directives must carry this step's SEAL_STEP_TOKEN (@@SEAL:<token> {...})",
                            "line": sanitized_line,
                        }),
                        &Value::Object(Default::default()),
                    );
                    if !untrusted_flagged {
                        untrusted_flagged = true;
                        let _ = store.add_red_flag(
                            run_id,
                            Some(&step.id),
                            "protocol_untrusted_assert",
                            RedFlagSeverity::Warning,
                            "ignored @@SEAL assert without a valid step token (possible log injection or outdated probe)",
                            &json!({"step": opts.name}),
                            "seal",
                        );
                        eprintln!(
                            "[seal][flag:warning] protocol_untrusted_assert: assert line ignored (missing or invalid SEAL_STEP_TOKEN)"
                        );
                    }
                }
                Ok(_) if parsed.token.is_some() && !trusted => {
                    directives_rejected += 1;
                    eprintln!("[seal][protocol] directive rejected: invalid SEAL_STEP_TOKEN");
                    let _ = store.append_event(
                        run_id,
                        Some(&step.id),
                        "protocol.rejected",
                        "seal",
                        &json!({
                            "reason": "invalid SEAL_STEP_TOKEN on @@SEAL:<token> directive",
                            "line": sanitized_line,
                        }),
                        &Value::Object(Default::default()),
                    );
                }
                Ok(dir) => match apply_directive(&ctx, dir) {
                    Ok(()) => directives_applied += 1,
                    Err(StoreError::Sealed(..)) => directives_failed += 1,
                    Err(err) => {
                        directives_failed += 1;
                        eprintln!("[seal][protocol] directive failed: {err}");
                        let _ = store.append_event(
                            run_id,
                            Some(&step.id),
                            "protocol.error",
                            "seal",
                            &json!({"line": sanitized_line, "error": err.to_string()}),
                            &Value::Object(Default::default()),
                        );
                    }
                },
                Err(e) => {
                    directives_failed += 1;
                    eprintln!("[seal][protocol] parse error: {e}");
                    let _ = store.append_event(
                        run_id,
                        Some(&step.id),
                        "protocol.parse_error",
                        "protocol",
                        &json!({"line": sanitized_line, "error": e}),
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
            let _ = stdout_file.write_all(&line_bytes);
        } else {
            let _ = stderr_file.write_all(&line_bytes);
        }
    };

    let mut handle_msg = |msg: StreamMsg, readers_done: &mut usize| match msg {
        StreamMsg::Stdout(b) => process_line(true, b),
        StreamMsg::Stderr(b) => process_line(false, b),
        StreamMsg::Done => *readers_done += 1,
    };

    loop {
        for _ in 0..MAX_LINES_PER_TICK {
            match rx.try_recv() {
                Ok(msg) => handle_msg(msg, &mut readers_done),
                Err(_) => break,
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                #[cfg(unix)]
                if exit_code.is_none() {
                    use std::os::unix::process::ExitStatusExt;
                    exit_code = status.signal().map(|s| 128 + s);
                }
                break;
            }
            Ok(None) => {
                let sig = INTERRUPTED.load(Ordering::SeqCst);
                if sig != 0 {
                    interrupted_by = Some(sig);
                    let _ = terminate(&mut child, own_group);
                    exit_code = Some(128 + sig);
                    break;
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    timed_out = true;
                    let _ = terminate(&mut child, own_group);
                    exit_code = Some(124);
                    break;
                }
                if let Ok(msg) = rx.recv_timeout(Duration::from_millis(40)) {
                    handle_msg(msg, &mut readers_done);
                }
            }
            Err(_) => break,
        }
    }

    let drain_deadline = Instant::now() + OUTPUT_DRAIN_GRACE;
    while readers_done < 2 {
        let remaining = drain_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(msg) => handle_msg(msg, &mut readers_done),
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let output_detached = readers_done < 2;
    if output_detached {
        drop(rx);
        drop(out_handle);
        drop(err_handle);
    } else {
        let _ = out_handle.join();
        let _ = err_handle.join();
        while let Ok(msg) = rx.try_recv() {
            handle_msg(msg, &mut readers_done);
        }
    }
    if interrupted_by.is_none() {
        let sig = INTERRUPTED.load(Ordering::SeqCst);
        if sig != 0 {
            interrupted_by = Some(sig);
        }
    }
    drop(guard);

    let _ = stdout_file.flush();
    let _ = stderr_file.flush();
    drop(stdout_file);
    drop(stderr_file);

    let duration_ms = started.elapsed().as_millis() as i64;
    let status = if interrupted_by.is_some() {
        StepStatus::Aborted
    } else if timed_out {
        StepStatus::Timeout
    } else if exit_code == Some(opts.expect_exit) {
        StepStatus::Passed
    } else {
        StepStatus::Failed
    };

    let finish_result = store.finish_step(
        &step.id,
        status,
        exit_code,
        StreamSource::File(&stdout_path),
        StreamSource::File(&stderr_path),
        duration_ms,
    );
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);
    finish_result?;

    if output_detached {
        let _ = store.append_event(
            run_id,
            Some(&step.id),
            "exec.output_detached",
            "seal",
            &json!({"msg": "background processes still hold stdout/stderr; later output is not captured"}),
            &Value::Object(Default::default()),
        );
    }

    match status {
        StepStatus::Aborted => record_exec_flag(
            store,
            run_id,
            &step.id,
            "exec_interrupted",
            false,
            format!(
                "step '{}' was interrupted by signal {}",
                opts.name,
                interrupted_by.unwrap_or_default()
            ),
            json!({"step": opts.name, "signal": interrupted_by}),
        ),
        StepStatus::Timeout => record_exec_flag(
            store,
            run_id,
            &step.id,
            "exec_timeout",
            opts.allow_fail,
            format!(
                "step '{}' timed out after {}s",
                opts.name,
                opts.timeout_secs.unwrap_or_default()
            ),
            json!({"step": opts.name, "timeout_secs": opts.timeout_secs}),
        ),
        StepStatus::Failed => record_exec_flag(
            store,
            run_id,
            &step.id,
            "exec_failed",
            opts.allow_fail,
            format!(
                "step '{}' exited with {:?} (expected {})",
                opts.name, exit_code, opts.expect_exit
            ),
            json!({"step": opts.name, "exit_code": exit_code, "expected_exit": opts.expect_exit}),
        ),
        _ => {}
    }

    Ok(ExecOutcome {
        step_id: step.id,
        status,
        exit_code,
        duration_ms,
        directives_applied,
        directives_rejected,
        directives_failed,
        interrupted_by,
        output_detached,
    })
}
