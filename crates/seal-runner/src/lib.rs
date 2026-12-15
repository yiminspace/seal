pub mod exec;
pub mod git;
pub mod html;

#[cfg(test)]
mod tests {
    use super::exec::{ExecOptions, run_exec};
    use super::git::capture_git_baseline;
    use super::html::export_single_file_html;
    use seal_core::model::*;
    use seal_core::spec::build_quick_spec;
    use seal_store::{CreateRunInput, SealStore};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::process::Command;
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    fn new_run(store: &SealStore) -> RunRecord {
        let spec = build_quick_spec(
            "Protocol smoke",
            "orders-api",
            Some("proto-smoke"),
            &["run script".into()],
            &[],
            &[],
        )
        .unwrap();
        store
            .create_run(CreateRunInput {
                title: "Protocol smoke".into(),
                tier: Tier::Quick,
                mode: "local".into(),
                spec,
                hot_group_id: None,
                previous_run_id: None,
                repo_path: None,
                git_branch: Some("main".into()),
                git_head: Some("1234567890abcdef".into()),
                git_dirty: false,
                diff_bytes: None,
                untracked_bytes: None,
                baseline_tracked_sha: None,
                baseline_untracked_sha: None,
                baseline_files: vec![],
                env_summary: None,
                labels: BTreeMap::new(),
                metadata: json!({}),
            })
            .unwrap()
    }

    fn sh(name: &str, script: String) -> ExecOptions {
        let mut opts = ExecOptions::new(name, vec!["sh".into(), "-c".into(), script]);
        opts.echo = false;
        opts.timeout_secs = Some(15);
        opts
    }

    #[test]
    fn exec_parses_seal_protocol_and_exports_html() {
        let dir = tempdir().unwrap();
        let store = SealStore::open(dir.path()).unwrap();
        let run = new_run(&store);

        let art_file = dir.path().join("snap.json");
        std::fs::write(&art_file, r#"{"state":"done"}"#).unwrap();

        let script = format!(
            concat!(
                "echo 'normal output line'\n",
                "echo '@@SEAL {{\"type\":\"env\",\"summary\":\"local@1234567 · pg OK\"}}'\n",
                "echo '@@SEAL {{\"type\":\"progress\",\"msg\":\"step 1 running\"}}'\n",
                "echo '@@SEAL {{\"type\":\"link\",\"kind\":\"trace\",\"label\":\"Trace\",\"url\":\"http://127.0.0.1:9000/t/1\"}}'\n",
                "echo '@@SEAL {{\"type\":\"artifact\",\"path\":\"{}\",\"kind\":\"snapshot\"}}'\n",
                "echo '@@SEAL {{\"type\":\"flag\",\"code\":\"http_5xx\",\"severity\":\"blocker\",\"msg\":\"saw 502\"}}'\n",
                "echo '@@SEAL {{\"type\":\"assert\",\"criterion\":\"main\",\"status\":\"passed\",\"actual\":\"forged\"}}'\n",
                "echo \"@@SEAL:$SEAL_STEP_TOKEN {{\\\"type\\\":\\\"assert\\\",\\\"criterion\\\":\\\"main\\\",\\\"status\\\":\\\"passed\\\",\\\"actual\\\":\\\"ok\\\"}}\"\n"
            ),
            art_file.display()
        );

        let outcome = run_exec(&store, &run.id, sh("proto-test", script)).unwrap();

        assert_eq!(outcome.status, StepStatus::Passed);
        assert_eq!(outcome.directives_applied, 6);
        assert_eq!(outcome.directives_rejected, 1);

        let bundle = store.load_bundle(&run.id).unwrap();
        assert_eq!(
            bundle.run.env_summary.as_deref(),
            Some("local@1234567 · pg OK")
        );
        let codes: Vec<&str> = bundle.red_flags.iter().map(|f| f.code.as_str()).collect();
        assert_eq!(codes, vec!["http_5xx", "protocol_untrusted_assert"]);
        assert_eq!(bundle.red_flags[1].severity, RedFlagSeverity::Warning);
        assert_eq!(bundle.links.len(), 1);
        assert_eq!(bundle.artifacts.len(), 1);
        assert_eq!(bundle.assertions.len(), 1);
        assert_eq!(bundle.assertions[0].evaluator, Evaluator::Auto);
        assert_eq!(bundle.assertions[0].actual, json!("ok"));
        assert_eq!(
            bundle.assertions[0].step_id.as_deref(),
            Some(outcome.step_id.as_str())
        );

        let html_path = dir.path().join("report.html");
        export_single_file_html(&store, &bundle, &html_path).unwrap();
        let html = std::fs::read_to_string(&html_path).unwrap();
        assert!(html.contains("http_5xx"));
        assert!(html.contains("local@1234567"));
        assert!(html.contains("normal output line"));
    }

    #[test]
    fn exec_failure_and_expected_exit_feed_the_gate() {
        let dir = tempdir().unwrap();
        let store = SealStore::open(dir.path()).unwrap();
        let run = new_run(&store);

        let failed = run_exec(&store, &run.id, sh("boom", "exit 3".into())).unwrap();
        assert_eq!(failed.status, StepStatus::Failed);
        assert_eq!(failed.exit_code, Some(3));

        let mut expected = sh("expected-three", "exit 3".into());
        expected.expect_exit = 3;
        let ok = run_exec(&store, &run.id, expected).unwrap();
        assert_eq!(ok.status, StepStatus::Passed);

        let mut tolerated = sh("tolerated", "exit 5".into());
        tolerated.allow_fail = true;
        run_exec(&store, &run.id, tolerated).unwrap();

        let bundle = store.load_bundle(&run.id).unwrap();
        let flags: Vec<(&str, RedFlagSeverity)> = bundle
            .red_flags
            .iter()
            .map(|f| (f.code.as_str(), f.severity))
            .collect();
        assert_eq!(
            flags,
            vec![
                ("exec_failed", RedFlagSeverity::Blocker),
                ("exec_failed", RedFlagSeverity::Warning)
            ]
        );
    }

    #[test]
    fn timeout_kills_the_whole_process_group() {
        let dir = tempdir().unwrap();
        let store = SealStore::open(dir.path()).unwrap();
        let run = new_run(&store);

        let mut opts = sh(
            "hang",
            "sleep 30 & echo started; sleep 30; echo never".into(),
        );
        opts.timeout_secs = Some(1);
        let began = Instant::now();
        let outcome = run_exec(&store, &run.id, opts).unwrap();
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "timeout took {:?}",
            began.elapsed()
        );
        assert_eq!(outcome.status, StepStatus::Timeout);
        assert_eq!(outcome.exit_code, Some(124));
        assert!(!outcome.output_detached);
        let bundle = store.load_bundle(&run.id).unwrap();
        assert!(
            bundle
                .red_flags
                .iter()
                .any(|f| f.code == "exec_timeout" && f.severity == RedFlagSeverity::Blocker)
        );
        let stdout_sha = bundle.steps[0].stdout_blob_sha.clone().unwrap();
        let out = String::from_utf8(store.get_blob_bytes(&stdout_sha).unwrap()).unwrap();
        assert!(out.contains("started"));
        assert!(!out.contains("never"));
    }

    #[test]
    fn flooding_output_cannot_starve_the_timeout() {
        let dir = tempdir().unwrap();
        let store = SealStore::open(dir.path()).unwrap();
        let run = new_run(&store);
        let mut opts = sh("flood", "yes seal-flood-line".into());
        opts.timeout_secs = Some(1);
        let began = Instant::now();
        let outcome = run_exec(&store, &run.id, opts).unwrap();
        assert!(
            began.elapsed() < Duration::from_secs(15),
            "flood timeout took {:?}",
            began.elapsed()
        );
        assert_eq!(outcome.status, StepStatus::Timeout);
    }

    #[test]
    fn failing_tokened_directive_is_reported() {
        let dir = tempdir().unwrap();
        let store = SealStore::open(dir.path()).unwrap();
        let spec =
            build_quick_spec("strict", "orders-api", Some("strict-case"), &[], &[], &[]).unwrap();
        let run = store
            .create_run(CreateRunInput {
                title: "strict".into(),
                tier: Tier::Strict,
                mode: "local".into(),
                spec,
                hot_group_id: None,
                previous_run_id: None,
                repo_path: None,
                git_branch: None,
                git_head: None,
                git_dirty: false,
                diff_bytes: None,
                untracked_bytes: None,
                baseline_tracked_sha: None,
                baseline_untracked_sha: None,
                baseline_files: vec![],
                env_summary: None,
                labels: BTreeMap::new(),
                metadata: json!({}),
            })
            .unwrap();
        let script = "echo \"@@SEAL:$SEAL_STEP_TOKEN {\\\"type\\\":\\\"assert\\\",\\\"criterion\\\":\\\"typo\\\",\\\"status\\\":\\\"passed\\\"}\"".to_string();
        let outcome = run_exec(&store, &run.id, sh("typo", script)).unwrap();
        assert_eq!(outcome.directives_failed, 1);
        let bundle = store.load_bundle(&run.id).unwrap();
        assert!(bundle.assertions.is_empty());
        assert!(
            bundle
                .events
                .iter()
                .any(|e| e.event_type == "protocol.error")
        );
    }

    #[test]
    fn background_children_do_not_hang_exec_after_exit() {
        let dir = tempdir().unwrap();
        let store = SealStore::open(dir.path()).unwrap();
        let run = new_run(&store);
        let began = Instant::now();
        let outcome = run_exec(
            &store,
            &run.id,
            sh("daemonize", "(sleep 20 &) ; echo done".into()),
        )
        .unwrap();
        assert!(began.elapsed() < Duration::from_secs(10));
        assert_eq!(outcome.status, StepStatus::Passed);
    }

    #[test]
    fn baseline_captures_untracked_content_and_skips_symlink_targets() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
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
            assert!(st.status.success(), "{:?}", st);
        };
        git(&["init", "-q"]);
        std::fs::write(repo.join("a.txt"), "one\n").unwrap();
        git(&["add", "a.txt"]);
        git(&["commit", "-q", "-m", "init"]);

        let clean = capture_git_baseline(&repo).unwrap();
        assert!(!clean.dirty);

        std::fs::write(repo.join("a.txt"), "two\n").unwrap();
        std::fs::write(repo.join("new file.txt"), "fresh\n").unwrap();
        let secret = dir.path().join("secret.key");
        std::fs::write(&secret, "do-not-capture").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret, repo.join("link.key")).unwrap();

        let dirty = capture_git_baseline(&repo).unwrap();
        assert!(dirty.dirty);
        assert_ne!(clean.tracked_sha, dirty.tracked_sha);
        let fresh = dirty
            .untracked_files
            .iter()
            .find(|f| f.record.path == "new file.txt")
            .unwrap();
        assert!(fresh.record.captured);
        assert_eq!(fresh.content.as_deref(), Some(&b"fresh\n"[..]));
        #[cfg(unix)]
        {
            let link = dirty
                .untracked_files
                .iter()
                .find(|f| f.record.path == "link.key")
                .unwrap();
            assert!(link.content.is_none());
            assert!(link.record.symlink_target.is_some());
        }

        std::fs::write(repo.join("new file.txt"), "changed\n").unwrap();
        let later = capture_git_baseline(&repo).unwrap();
        assert_eq!(later.tracked_sha, dirty.tracked_sha);
        assert_ne!(later.untracked_sha, dirty.untracked_sha);
    }

    #[test]
    fn baseline_detects_staged_changes_in_unborn_head_repo() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("unborn");
        std::fs::create_dir_all(&repo).unwrap();
        let git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .unwrap();
            assert!(st.status.success(), "{:?}", st);
        };
        git(&["init", "-q"]);
        std::fs::write(repo.join("app.txt"), "v1\n").unwrap();
        git(&["add", "app.txt"]);
        let b1 = capture_git_baseline(&repo).unwrap();
        assert!(b1.head.is_none());
        assert!(b1.diff_bytes.is_some());

        std::fs::write(repo.join("app.txt"), "v2\n").unwrap();
        let b2 = capture_git_baseline(&repo).unwrap();
        assert_ne!(b1.tracked_sha, b2.tracked_sha);

        git(&["add", "app.txt"]);
        let b3 = capture_git_baseline(&repo).unwrap();
        assert_ne!(b1.tracked_sha, b3.tracked_sha);
        assert_ne!(b2.tracked_sha, b3.tracked_sha);
    }

    #[test]
    fn wrong_step_token_rejects_non_assert_directives_and_parse_errors_count() {
        let dir = tempdir().unwrap();
        let store = SealStore::open(dir.path()).unwrap();
        let run = new_run(&store);
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, "top-secret").unwrap();

        let script = format!(
            concat!(
                "echo '@@SEAL:wrong_token {{\"type\":\"flag\",\"code\":\"fake\",\"msg\":\"bad\"}}'\n",
                "echo '@@SEAL:wrong_token {{\"type\":\"artifact\",\"path\":\"{}\"}}'\n",
                "echo '@@SEAL:wrong_token {{broken-json'\n",
                "echo \"@@SEAL:$SEAL_STEP_TOKEN {{broken-json\"\n"
            ),
            secret.display()
        );
        let outcome = run_exec(&store, &run.id, sh("bad-proto", script)).unwrap();
        assert_eq!(outcome.directives_applied, 0);
        assert_eq!(outcome.directives_rejected, 3);
        assert_eq!(outcome.directives_failed, 1);

        let bundle = store.load_bundle(&run.id).unwrap();
        assert!(bundle.red_flags.is_empty());
        assert!(bundle.artifacts.is_empty());
        assert_eq!(
            bundle
                .events
                .iter()
                .filter(|e| e.event_type == "protocol.rejected")
                .count(),
            3
        );
        let parse_err = bundle
            .events
            .iter()
            .find(|e| e.event_type == "protocol.parse_error")
            .unwrap();
        assert!(
            parse_err.payload["line"]
                .as_str()
                .unwrap()
                .contains("[STEP_TOKEN]")
        );
    }
}
