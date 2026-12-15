pub mod exec;
pub mod git;
pub mod html;

#[cfg(test)]
mod tests {
    use super::exec::{ExecOptions, run_exec};
    use super::html::export_single_file_html;
    use seal_core::model::*;
    use seal_core::spec::build_quick_spec;
    use seal_store::{CreateRunInput, SealStore};
    use serde_json::json;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    #[test]
    fn exec_parses_seal_protocol_and_exports_html() {
        let dir = tempdir().unwrap();
        let store = SealStore::open(dir.path()).unwrap();
        let spec = build_quick_spec(
            "Protocol smoke",
            "orders-api",
            Some("proto-smoke"),
            &["run script".into()],
            &[],
            &[],
        )
        .unwrap();

        let run = store
            .create_run(CreateRunInput {
                title: "Protocol smoke".into(),
                tier: Tier::Quick,
                mode: RunMode::Local,
                spec,
                hot_group_id: None,
                previous_run_id: None,
                repo_path: None,
                git_branch: Some("main".into()),
                git_head: Some("1234567890abcdef".into()),
                git_dirty: false,
                diff_bytes: None,
                untracked_bytes: None,
                env_summary: None,
                labels: BTreeMap::new(),
                metadata: json!({}),
            })
            .unwrap();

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
                "echo '@@SEAL {{\"type\":\"assert\",\"criterion\":\"main\",\"status\":\"passed\",\"evaluator\":\"auto\",\"actual\":\"ok\"}}'\n"
            ),
            art_file.display()
        );

        let outcome = run_exec(
            &store,
            &run.id,
            ExecOptions {
                name: "proto-test".into(),
                argv: vec!["sh".into(), "-c".into(), script],
                cwd: None,
                timeout_secs: Some(15),
                echo: false,
                correlation: json!({}),
            },
        )
        .unwrap();

        assert_eq!(outcome.status, StepStatus::Passed);
        assert_eq!(outcome.directives_applied, 6);

        let bundle = store.load_bundle(&run.id).unwrap();
        assert_eq!(
            bundle.run.env_summary.as_deref(),
            Some("local@1234567 · pg OK")
        );
        assert_eq!(bundle.red_flags.len(), 1);
        assert_eq!(bundle.red_flags[0].code, "http_5xx");
        assert_eq!(bundle.links.len(), 1);
        assert_eq!(bundle.artifacts.len(), 1);
        assert_eq!(bundle.assertions.len(), 1);
        assert_eq!(bundle.assertions[0].evaluator, Evaluator::Auto);

        let html_path = dir.path().join("report.html");
        export_single_file_html(&store, &bundle, &html_path).unwrap();
        let html = std::fs::read_to_string(&html_path).unwrap();
        assert!(html.contains("http_5xx"));
        assert!(html.contains("local@1234567"));
        assert!(html.contains("normal output line"));
    }
}
