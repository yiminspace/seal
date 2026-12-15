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
    assert!(finished.status.success());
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
