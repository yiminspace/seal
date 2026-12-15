use std::fs;
use std::process::Command;
use tempfile::tempdir;

fn seal_cmd(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_seal"));
    cmd.env("SEAL_HOME", home);
    cmd.env("SEAL_NO_AUTO_UPDATE", "1");
    cmd.env_remove("SEAL_RUN_ID");
    cmd
}

#[test]
fn cli_quick_run_red_flag_gate_external_report_and_html_export() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("seal_home");

    let out = seal_cmd(&home)
        .args([
            "start",
            "Checkout retry idempotency smoke",
            "--service",
            "orders-api",
            "--mode",
            "local",
            "--expect",
            "duplicate POST returns same order_id",
            "--hot-group",
            "grp_checkout",
            "--label",
            "issue=ORD-42",
            "--id-only",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run_id = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert!(run_id.starts_with("seal_"));

    let snap = tmp.path().join("final-state.json");
    fs::write(&snap, r#"{"order_id":"ord_42","status":"completed"}"#).unwrap();
    let script = format!(
        concat!(
            "echo 'running probe'\n",
            "echo '@@SEAL {{\"type\":\"env\",\"summary\":\"local@abc1234 · pg OK\"}}'\n",
            "echo '@@SEAL {{\"type\":\"progress\",\"msg\":\"[+2s] request sent\"}}'\n",
            "echo '@@SEAL {{\"type\":\"link\",\"kind\":\"trace\",\"label\":\"Local Trace\",\"url\":\"http://127.0.0.1:9000/traces/1\"}}'\n",
            "echo '@@SEAL {{\"type\":\"link\",\"kind\":\"viewer\",\"label\":\"Session Viewer\",\"url\":\"custom-viewer://session/42\"}}'\n",
            "echo '@@SEAL {{\"type\":\"link\",\"kind\":\"viewer\",\"label\":\"Session Viewer\",\"url\":\"custom-viewer://session/42\"}}'\n",
            "echo '@@SEAL {{\"type\":\"link\",\"kind\":\"pr\",\"label\":\"PR #42\",\"url\":\"https://github.com/example/orders-api/pull/42\"}}'\n",
            "echo '@@SEAL {{\"type\":\"link\",\"kind\":\"pr\",\"label\":\"PR #42\",\"url\":\"https://github.com/example/orders-api/pull/42\"}}'\n",
            "echo '@@SEAL {{\"type\":\"artifact\",\"path\":\"{}\",\"kind\":\"snapshot\"}}'\n",
            "echo '@@SEAL {{\"type\":\"flag\",\"code\":\"http_5xx\",\"severity\":\"blocker\",\"msg\":\"retry hit upstream 502\"}}'\n"
        ),
        snap.display()
    );
    let exec_out = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run_id)
        .args([
            "exec",
            "--name",
            "probe-checkout",
            "--",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .unwrap();
    assert!(exec_out.status.success());

    let asrt = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run_id)
        .args([
            "assert",
            "main",
            "--status",
            "passed",
            "--actual",
            "internal-harness confirmed order_id=ord_42",
        ])
        .output()
        .unwrap();
    assert!(
        asrt.status.success(),
        "assert failed: {}",
        String::from_utf8_lossy(&asrt.stderr)
    );

    let blocked = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run_id)
        .args(["finish", "--status", "passed", "--summary", "looks fine"])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("SEAL GATE BLOCKED"));

    let finished = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run_id)
        .args([
            "finish",
            "--auto",
            "--summary",
            "internal-harness ran with Bearer secret_token_1234567890",
        ])
        .output()
        .unwrap();
    assert_eq!(finished.status.code(), Some(2));
    let verdict = String::from_utf8(finished.stdout).unwrap();
    assert!(verdict.contains("[NEEDS_REVIEW]"));
    assert!(verdict.contains("http_5xx"));
    assert!(verdict.contains("local@abc1234"));
    assert_eq!(verdict.matches("Session Viewer").count(), 1);
    assert_eq!(verdict.matches("PR #42").count(), 1);

    let ext = seal_cmd(&home)
        .args([
            "report",
            &run_id,
            "--external",
            "--redact",
            "internal-harness",
        ])
        .output()
        .unwrap();
    assert!(ext.status.success());
    let ext_txt = String::from_utf8(ext.stdout).unwrap();
    assert!(!ext_txt.contains("internal-harness"));
    assert!(!ext_txt.contains("secret_token_1234567890"));
    assert!(!ext_txt.contains("127.0.0.1"));
    assert!(!ext_txt.contains("custom-viewer://"));
    assert!(!ext_txt.contains("Session Viewer"));
    assert_eq!(ext_txt.matches("PR #42").count(), 1);

    let html_file = tmp.path().join("out.html");
    let exp = seal_cmd(&home)
        .args(["export", &run_id, "--html", html_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(exp.status.success());
    let html = fs::read_to_string(&html_file).unwrap();
    assert!(html.contains("http_5xx"));
    assert!(html.contains("final-state.json"));
    assert_eq!(html.matches("[viewer] Session Viewer").count(), 1);

    let list_out = seal_cmd(&home)
        .args(["list", "--service", "orders-api", "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let items: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert!(items[0]["stored_bytes"].as_u64().unwrap() > 0);
    assert_eq!(items[0]["blocker_flags"].as_u64().unwrap(), 1);

    let late = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run_id)
        .args(["assert", "main", "--status", "passed", "--actual", "late"])
        .output()
        .unwrap();
    assert_eq!(late.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&late.stderr).contains("sealed"));

    let verify = seal_cmd(&home).args(["verify", &run_id]).output().unwrap();
    assert_eq!(verify.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&verify.stdout).starts_with("OK "));
}

fn start_quick(home: &std::path::Path, extra: &[&str]) -> String {
    let mut args = vec![
        "start",
        "gate check",
        "--service",
        "orders-api",
        "--id-only",
    ];
    args.extend_from_slice(extra);
    let out = seal_cmd(home).args(&args).output().unwrap();
    assert!(
        out.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn cli_zero_evidence_exec_failure_and_exit_codes() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("seal_home");

    let empty = start_quick(&home, &["--mode", "staging"]);
    let manual = seal_cmd(&home)
        .env("SEAL_RUN_ID", &empty)
        .args(["finish", "--status", "passed"])
        .output()
        .unwrap();
    assert_eq!(manual.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&manual.stderr).contains("zero evidence"));
    let auto = seal_cmd(&home)
        .env("SEAL_RUN_ID", &empty)
        .args(["finish", "--auto"])
        .output()
        .unwrap();
    assert_eq!(auto.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&auto.stdout).contains("[INCOMPLETE]"));

    let failing = start_quick(&home, &[]);
    let exec = seal_cmd(&home)
        .env("SEAL_RUN_ID", &failing)
        .args([
            "exec", "--quiet", "--name", "probe", "--", "sh", "-c", "exit 7",
        ])
        .output()
        .unwrap();
    assert_eq!(exec.status.code(), Some(7));
    let asrt = seal_cmd(&home)
        .env("SEAL_RUN_ID", &failing)
        .args([
            "assert",
            "main",
            "--status",
            "passed",
            "--actual",
            "looked fine",
            "--evaluator",
            "auto",
        ])
        .output()
        .unwrap();
    assert!(asrt.status.success());
    assert!(String::from_utf8_lossy(&asrt.stderr).contains("recording as 'agent'"));
    let rec: serde_json::Value = serde_json::from_slice(&asrt.stdout).unwrap();
    assert_eq!(rec["evaluator"], "agent");
    let fin = seal_cmd(&home)
        .env("SEAL_RUN_ID", &failing)
        .args(["finish", "--auto"])
        .output()
        .unwrap();
    assert_eq!(fin.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&fin.stdout).contains("exec_failed"));

    let probe = start_quick(&home, &[]);
    let script = concat!(
        "echo \"@@SEAL:$SEAL_STEP_TOKEN {\\\"type\\\":\\\"assert\\\",\\\"criterion\\\":\\\"main\\\",\\\"status\\\":\\\"passed\\\",\\\"actual\\\":\\\"200\\\"}\"\n",
        "seal assert extra --status passed --actual nested --evaluator auto\n"
    );
    let exec_ok = seal_cmd(&home)
        .env("SEAL_RUN_ID", &probe)
        .env(
            "PATH",
            format!(
                "{}:{}",
                std::path::Path::new(env!("CARGO_BIN_EXE_seal"))
                    .parent()
                    .unwrap()
                    .display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .args(["exec", "--quiet", "--", "sh", "-c", script])
        .output()
        .unwrap();
    assert!(
        exec_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&exec_ok.stderr)
    );
    let fin_ok = seal_cmd(&home)
        .env("SEAL_RUN_ID", &probe)
        .args(["finish", "--auto", "--json"])
        .output()
        .unwrap();
    assert_eq!(fin_ok.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&fin_ok.stdout).unwrap();
    let assertions = doc["bundle"]["assertions"].as_array().unwrap();
    assert_eq!(assertions.len(), 2);
    assert!(assertions.iter().all(|a| a["evaluator"] == "auto"));
    assert!(assertions.iter().all(|a| a["step_id"].is_string()));
}

#[test]
fn cli_baseline_drift_blocks_pass() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("seal_home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .output()
            .unwrap();
        assert!(st.status.success());
    };
    git(&["init", "-q"]);
    fs::write(repo.join("app.txt"), "v1\n").unwrap();
    git(&["add", "app.txt"]);
    git(&["commit", "-q", "-m", "init"]);

    let run = start_quick(&home, &["--repo", repo.to_str().unwrap()]);
    let asrt = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run)
        .args(["assert", "main", "--status", "passed", "--actual", "ok"])
        .output()
        .unwrap();
    assert!(asrt.status.success());
    fs::write(repo.join("app.txt"), "v2\n").unwrap();

    let blocked = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run)
        .args(["finish", "--status", "passed"])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("baseline_drift"));

    let auto = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run)
        .args(["finish", "--auto"])
        .output()
        .unwrap();
    assert_eq!(auto.status.code(), Some(2));
    let card = String::from_utf8_lossy(&auto.stdout);
    assert_eq!(
        card.matches("[BLOCKER] `baseline_drift`").count(),
        1,
        "{card}"
    );
}

#[test]
fn cli_strict_spec_rejects_placeholders_and_invalid_repo() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("seal_home");
    let spec_path = tmp.path().join("checkout-retry.spec.json");

    let bad_init = seal_cmd(&home)
        .args([
            "spec",
            "init",
            tmp.path().join("spec.json").to_str().unwrap(),
            "--service",
            "orders-api",
        ])
        .output()
        .unwrap();
    assert!(!bad_init.status.success());

    let ok_init = seal_cmd(&home)
        .args([
            "spec",
            "init",
            spec_path.to_str().unwrap(),
            "--id",
            "checkout-retry",
            "--service",
            "orders-api",
            "--criteria",
            "2",
        ])
        .output()
        .unwrap();
    assert!(ok_init.status.success());

    let val_fail = seal_cmd(&home)
        .args(["spec", "validate", spec_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!val_fail.status.success());

    let bad_repo = seal_cmd(&home)
        .args([
            "start",
            "Bad repo test",
            "--service",
            "orders-api",
            "--repo",
            "/nonexistent/path/orders-api",
        ])
        .output()
        .unwrap();
    assert!(!bad_repo.status.success());
}

#[test]
fn cli_finish_rejects_auto_with_status_and_blocks_missing_repo() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("seal_home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .output()
            .unwrap();
        assert!(st.status.success());
    };
    git(&["init", "-q"]);
    fs::write(repo.join("app.txt"), "v1\n").unwrap();
    git(&["add", "app.txt"]);
    git(&["commit", "-q", "-m", "init"]);

    let run = start_quick(&home, &["--repo", repo.to_str().unwrap()]);
    let asrt = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run)
        .args(["assert", "main", "--status", "passed", "--actual", "ok"])
        .output()
        .unwrap();
    assert!(asrt.status.success());

    let conflict = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run)
        .args(["finish", "--auto", "--status", "failed"])
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    fs::remove_dir_all(&repo).unwrap();
    let blocked = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run)
        .args(["finish", "--status", "passed"])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("baseline_unavailable"));

    let auto = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run)
        .args(["finish", "--auto"])
        .output()
        .unwrap();
    assert_eq!(auto.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&auto.stdout).contains("[NEEDS_REVIEW]"));

    let repo2 = tmp.path().join("repo2");
    fs::create_dir_all(&repo2).unwrap();
    let git2 = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo2)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .output()
            .unwrap();
        assert!(st.status.success());
    };
    git2(&["init", "-q"]);
    fs::write(repo2.join("app.txt"), "v1\n").unwrap();
    git2(&["add", "app.txt"]);
    git2(&["commit", "-q", "-m", "init"]);

    let run2 = start_quick(&home, &["--repo", repo2.to_str().unwrap()]);
    let asrt2 = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run2)
        .args(["assert", "main", "--status", "passed", "--actual", "ok"])
        .output()
        .unwrap();
    assert!(asrt2.status.success());
    fs::remove_dir_all(&repo2).unwrap();

    let skipped = seal_cmd(&home)
        .env("SEAL_RUN_ID", &run2)
        .args(["finish", "--auto", "--skip-baseline-check"])
        .output()
        .unwrap();
    assert_eq!(skipped.status.code(), Some(0));
    let card = String::from_utf8_lossy(&skipped.stdout);
    assert!(card.contains("[PASSED]"));
    assert!(card.contains("baseline_check_skipped"));
}
