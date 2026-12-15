pub mod gate;
pub mod model;
pub mod protocol;
pub mod spec;
pub mod verdict;

#[cfg(test)]
mod tests {
    use super::gate::evaluate_finish_gate;
    use super::model::*;
    use super::protocol::{ProtocolDirective, parse_protocol_line};
    use super::spec::{build_quick_spec, spec_template, validate_spec_value};
    use super::verdict::{
        dedup_links, is_external_public_url, render_external_report, render_verdict_markdown,
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sample_bundle(tier: Tier) -> RunBundle {
        let spec = build_quick_spec(
            "Checkout retry idempotency",
            "orders-api",
            Some("checkout-retry"),
            &["duplicate POST returns same order_id".into()],
            &["no duplicate charge row".into()],
            &[],
        )
        .unwrap();
        RunBundle {
            run: RunRecord {
                id: "seal_test1234567890".into(),
                title: "Checkout retry idempotency".into(),
                tier,
                service: "orders-api".into(),
                category_id: "checkout-retry".into(),
                mode: RunMode::Local,
                status: RunStatus::Running,
                hot_group_id: None,
                previous_run_id: None,
                repo_path: Some("/Users/dev/workspace/orders-api".into()),
                git_branch: Some("main".into()),
                git_head: Some("abcdef1234567890".into()),
                git_dirty: true,
                diff_blob_sha: None,
                untracked_blob_sha: None,
                spec_sha256: "abc".into(),
                env_summary: Some("local@abcdef1 · postgres OK".into()),
                labels: BTreeMap::new(),
                metadata: json!({}),
                summary: Some("verified via /tmp/probe.py with Bearer secret_token_1234567890 and internal-harness".into()),
                pinned: false,
                created_at: utc_now(),
                updated_at: utc_now(),
                finished_at: None,
            },
            spec,
            steps: vec![],
            red_flags: vec![],
            assertions: vec![AssertionRecord {
                id: 1,
                run_id: "seal_test1234567890".into(),
                criterion_id: "main".into(),
                name: "duplicate POST returns same order_id".into(),
                expected: json!({"behavior": "duplicate POST returns same order_id"}),
                actual: json!("order_id=ord_42 matched across retries"),
                status: AssertionStatus::Passed,
                evaluator: Evaluator::Agent,
                source: Some("probe".into()),
                details: None,
                created_at: utc_now(),
            }],
            events: vec![],
            artifacts: vec![],
            links: vec![
                LinkRecord {
                    id: 1,
                    run_id: "seal_test1234567890".into(),
                    kind: "trace".into(),
                    label: "Local Trace".into(),
                    url: "http://127.0.0.1:9000/traces/1".into(),
                    created_at: utc_now(),
                },
                LinkRecord {
                    id: 2,
                    run_id: "seal_test1234567890".into(),
                    kind: "pr".into(),
                    label: "PR #42".into(),
                    url: "https://github.com/example/orders-api/pull/42".into(),
                    created_at: utc_now(),
                },
            ],
            storage: RunStorageStats {
                raw_bytes: 2048,
                stored_bytes: 512,
                blob_count: 2,
            },
        }
    }

    #[test]
    fn spec_rejects_placeholders_and_reserved_id() {
        assert!(spec_template("spec", None, Some("orders-api"), 1).is_err());
        let tpl = spec_template("checkout-retry", None, Some("orders-api"), 1).unwrap();
        let val = serde_json::to_value(&tpl).unwrap();
        assert!(validate_spec_value(&val, false).is_err());
        assert!(validate_spec_value(&val, true).is_ok());

        let bad_id = json!({
            "schema_version": 1,
            "id": "spec",
            "name": "test",
            "service": "orders-api",
            "description": "desc",
            "criteria": [{
                "id": "C1",
                "name": "point 1",
                "trigger": "POST /orders",
                "expected": "200"
            }]
        });
        assert!(validate_spec_value(&bad_id, false).is_err());
    }

    #[test]
    fn red_flag_gate_blocks_false_passed_and_respects_allowlist() {
        let mut bundle = sample_bundle(Tier::Quick);
        bundle.red_flags.push(RedFlagRecord {
            id: 1,
            run_id: bundle.run.id.clone(),
            step_id: None,
            code: "http_5xx".into(),
            severity: RedFlagSeverity::Blocker,
            message: "upstream returned 502".into(),
            evidence: json!({"status": 502}),
            source: "probe".into(),
            allowed_by_spec: false,
            created_at: utc_now(),
        });

        let denied = evaluate_finish_gate(&bundle, Some(RunStatus::Passed), false);
        assert!(!denied.allowed);
        assert_eq!(denied.resolved_status, RunStatus::NeedsReview);

        let auto_dec = evaluate_finish_gate(&bundle, None, true);
        assert!(auto_dec.allowed);
        assert_eq!(auto_dec.resolved_status, RunStatus::NeedsReview);

        bundle.spec.allowed_red_flags.push("http_5xx".into());
        let ok = evaluate_finish_gate(&bundle, Some(RunStatus::Passed), false);
        assert!(ok.allowed);
        assert_eq!(ok.resolved_status, RunStatus::Passed);
    }

    #[test]
    fn strict_tier_blocks_missing_assertions() {
        let mut bundle = sample_bundle(Tier::Strict);
        bundle.assertions.clear();
        let denied = evaluate_finish_gate(&bundle, Some(RunStatus::Passed), false);
        assert!(!denied.allowed);
        assert_eq!(denied.missing_criteria, vec!["main"]);
    }

    #[test]
    fn protocol_parses_seal_directives() {
        assert!(parse_protocol_line("plain log line").is_none());
        let parsed =
            parse_protocol_line(r#"@@SEAL {"type":"flag","code":"http_5xx","msg":"saw 502"}"#)
                .unwrap()
                .unwrap();
        match parsed {
            ProtocolDirective::Flag {
                code,
                severity,
                msg,
                ..
            } => {
                assert_eq!(code, "http_5xx");
                assert_eq!(severity, RedFlagSeverity::Blocker);
                assert_eq!(msg, "saw 502");
            }
            other => panic!("unexpected directive: {other:?}"),
        }
    }

    #[test]
    fn external_report_sanitizes_secrets_paths_localhost_and_custom_terms() {
        let mut bundle = sample_bundle(Tier::Quick);
        bundle.run.status = RunStatus::Passed;
        let card = render_verdict_markdown(&bundle);
        assert!(card.contains("[PASSED]"));
        assert!(card.contains("Local Trace"));

        let ext = render_external_report(&bundle, &["internal-harness".into()]);
        assert!(!ext.contains("secret_token_1234567890"));
        assert!(!ext.contains("/tmp/probe.py"));
        assert!(!ext.contains("internal-harness"));
        assert!(!ext.contains("127.0.0.1"));
        assert!(ext.contains("PR #42"));
    }

    #[test]
    fn plain_text_actual_wraps_as_json_string() {
        assert_eq!(parse_json_or_text("order created"), json!("order created"));
        assert_eq!(parse_json_or_text(r#"{"ok":true}"#), json!({"ok": true}));
    }

    #[test]
    fn links_deduplicate_and_external_report_filters_non_http_and_local_urls() {
        let mut bundle = sample_bundle(Tier::Quick);
        bundle.run.status = RunStatus::Passed;
        bundle.links.push(LinkRecord {
            id: 3,
            run_id: "seal_test1234567890".into(),
            kind: "pr".into(),
            label: "PR #42".into(),
            url: "https://github.com/example/orders-api/pull/42".into(),
            created_at: utc_now(),
        });
        bundle.links.push(LinkRecord {
            id: 4,
            run_id: "seal_test1234567890".into(),
            kind: "viewer".into(),
            label: "Custom Viewer".into(),
            url: "custom-viewer://session/abc123?env=dev".into(),
            created_at: utc_now(),
        });
        bundle.links.push(LinkRecord {
            id: 5,
            run_id: "seal_test1234567890".into(),
            kind: "viewer".into(),
            label: "Custom Viewer".into(),
            url: "custom-viewer://session/abc123?env=dev".into(),
            created_at: utc_now(),
        });
        bundle.links.push(LinkRecord {
            id: 6,
            run_id: "seal_test1234567890".into(),
            kind: "file".into(),
            label: "Local File".into(),
            url: "file:///tmp/report.html".into(),
            created_at: utc_now(),
        });
        bundle.links.push(LinkRecord {
            id: 7,
            run_id: "seal_test1234567890".into(),
            kind: "trace".into(),
            label: "Localhost Dev".into(),
            url: "http://devbox.local:8080/run/1".into(),
            created_at: utc_now(),
        });

        assert_eq!(dedup_links(&bundle.links).len(), 5);

        let card = render_verdict_markdown(&bundle);
        assert_eq!(card.matches("PR #42").count(), 1);
        assert_eq!(card.matches("Custom Viewer").count(), 1);

        let ext = render_external_report(&bundle, &[]);
        assert_eq!(ext.matches("PR #42").count(), 1);
        assert!(!ext.contains("Custom Viewer"));
        assert!(!ext.contains("custom-viewer://"));
        assert!(!ext.contains("file:///tmp/report.html"));
        assert!(!ext.contains("devbox.local"));
        assert!(!ext.contains("127.0.0.1"));

        assert!(is_external_public_url("https://github.com/org/repo/pull/1"));
        assert!(is_external_public_url(
            "http://example.org/path?x=127.0.0.1"
        ));
        assert!(is_external_public_url("https://1.1.1.1/status"));
        assert!(is_external_public_url("https://[2606:4700:4700::1111]/"));
        assert!(is_external_public_url(
            "https://[2606:4700:4700::1111]:8443/"
        ));
        assert!(!is_external_public_url("custom-app://session/1"));
        assert!(!is_external_public_url("file:///tmp/a"));
        assert!(!is_external_public_url("http://localhost:8080/a"));
        assert!(!is_external_public_url("http://sub.localhost/a"));
        assert!(!is_external_public_url("http://127.0.0.2:9000/a"));
        assert!(!is_external_public_url("http://[::1]:8080/a"));
        assert!(!is_external_public_url("http://[::1%25lo0]:8080/a"));
        assert!(!is_external_public_url("http://[fe80::1%25en0]/a"));
        assert!(!is_external_public_url("http://[internal-box]/a"));
        assert!(!is_external_public_url(
            "http://[2606:4700:4700::1111]extra/a"
        ));
        assert!(!is_external_public_url("http://0.0.0.0:3000/a"));
        assert!(!is_external_public_url("http://10.0.0.1/a"));
        assert!(!is_external_public_url("http://172.16.0.5/a"));
        assert!(!is_external_public_url("http://192.168.1.10/a"));
        assert!(!is_external_public_url(
            "http://169.254.169.254/latest/meta-data"
        ));
        assert!(!is_external_public_url("http://100.64.0.1/a"));
        assert!(!is_external_public_url("http://[::ffff:127.0.0.1]:9000/a"));
        assert!(!is_external_public_url("http://[::ffff:192.168.1.1]/a"));
        assert!(!is_external_public_url("http://[fc00::1]/a"));
        assert!(!is_external_public_url("http://[fe80::1]/a"));
        assert!(!is_external_public_url("http://myhost.local/a"));
        assert!(!is_external_public_url("http://svc.internal/a"));
        assert!(!is_external_public_url("http://host.localdomain/a"));
        assert!(!is_external_public_url("http://router.lan/a"));
        assert!(!is_external_public_url("http://backend:8080/a"));
        assert!(!is_external_public_url(
            "https://user:ghp_secret1234567890@github.com/org/repo"
        ));
        assert!(!is_external_public_url("http://127.0.0.1\\@example.com/"));
        assert!(!is_external_public_url("https://example.com/a\nb"));

        bundle.links.push(LinkRecord {
            id: 8,
            run_id: "seal_test1234567890".into(),
            kind: "trace".into(),
            label: "Leaky Link".into(),
            url: "https://example.com/run?token=ghp_secret1234567890".into(),
            created_at: utc_now(),
        });
        bundle.links.push(LinkRecord {
            id: 9,
            run_id: "seal_test1234567890".into(),
            kind: "trace".into(),
            label: "Redacted Host".into(),
            url: "https://internal-harness.example.com/run/1".into(),
            created_at: utc_now(),
        });
        let ext_redacted = render_external_report(&bundle, &["internal-harness".into()]);
        assert!(!ext_redacted.contains("ghp_secret1234567890"));
        assert!(!ext_redacted.contains("Leaky Link"));
        assert!(!ext_redacted.contains("internal-harness"));
        assert!(!ext_redacted.contains("Redacted Host"));
    }
}
