pub mod digest;
pub mod gate;
pub mod model;
pub mod protocol;
pub mod spec;
pub mod verdict;

#[cfg(test)]
mod tests {
    use super::digest::{canonical_json, compute_seal_digest};
    use super::gate::evaluate_finish_gate;
    use super::model::*;
    use super::protocol::{ProtocolDirective, parse_protocol_line};
    use super::spec::{build_quick_spec, spec_template, validate_spec_value};
    use super::verdict::{
        dedup_links, is_external_public_url, render_external_report, render_verdict_markdown,
        sanitize_external_text,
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
                mode: "local".into(),
                status: RunStatus::Running,
                hot_group_id: None,
                previous_run_id: None,
                repo_path: Some("/Users/dev/workspace/orders-api".into()),
                git_branch: Some("main".into()),
                git_head: Some("abcdef1234567890".into()),
                git_dirty: true,
                diff_blob_sha: None,
                untracked_blob_sha: None,
                baseline_tracked_sha: None,
                baseline_untracked_sha: None,
                spec_sha256: "abc".into(),
                env_summary: Some("local@abcdef1 · postgres OK".into()),
                labels: BTreeMap::new(),
                metadata: json!({}),
                summary: Some("verified via /tmp/probe.py with Bearer secret_token_1234567890 and internal-harness".into()),
                pinned: false,
                created_at: utc_now(),
                updated_at: utc_now(),
                finished_at: None,
                seal_digest: None,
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
                step_id: None,
                created_at: utc_now(),
            }],
            events: vec![],
            artifacts: vec![],
            baseline_files: vec![],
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
                .unwrap();
        assert!(parsed.token.is_none());
        assert!(!parsed.is_trusted("abc"));
        let parsed = parsed.directive.unwrap();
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
    fn protocol_token_prefix_marks_trusted_lines() {
        let line = r#"  @@SEAL:tok123 {"type":"assert","criterion":"main","status":"passed","actual":"ok"}"#;
        let parsed = parse_protocol_line(line).unwrap();
        assert_eq!(parsed.token.as_deref(), Some("tok123"));
        assert!(parsed.is_trusted("tok123"));
        assert!(!parsed.is_trusted("tok124"));
        assert!(!parsed.is_trusted(""));
        match parsed.directive.unwrap() {
            ProtocolDirective::Assert { evaluator, .. } => assert_eq!(evaluator, Evaluator::Auto),
            other => panic!("unexpected directive: {other:?}"),
        }
        assert!(parse_protocol_line("@@SEAL:tokenonly").is_none());
    }

    fn assertion(
        id: i64,
        criterion: &str,
        status: AssertionStatus,
        evaluator: Evaluator,
    ) -> AssertionRecord {
        AssertionRecord {
            id,
            run_id: "seal_test1234567890".into(),
            criterion_id: criterion.into(),
            name: criterion.into(),
            expected: json!(null),
            actual: json!("observed"),
            status,
            evaluator,
            source: None,
            details: None,
            step_id: None,
            created_at: utc_now(),
        }
    }

    #[test]
    fn quick_tier_without_any_evidence_cannot_pass() {
        let mut bundle = sample_bundle(Tier::Quick);
        bundle.assertions.clear();
        let auto = evaluate_finish_gate(&bundle, None, true);
        assert_eq!(auto.resolved_status, RunStatus::Incomplete);
        assert!(auto.no_evidence);
        let manual = evaluate_finish_gate(&bundle, Some(RunStatus::Passed), false);
        assert!(!manual.allowed);
        assert_eq!(manual.resolved_status, RunStatus::Incomplete);

        bundle.assertions.push(assertion(
            5,
            "status_ok",
            AssertionStatus::Passed,
            Evaluator::Agent,
        ));
        let ok = evaluate_finish_gate(&bundle, None, true);
        assert_eq!(ok.resolved_status, RunStatus::Passed);
    }

    #[test]
    fn latest_assertion_wins_but_history_is_kept_and_extra_failures_count() {
        let mut bundle = sample_bundle(Tier::Quick);
        bundle.assertions = vec![
            assertion(1, "main", AssertionStatus::Failed, Evaluator::Agent),
            assertion(2, "main", AssertionStatus::Passed, Evaluator::Agent),
        ];
        let dec = evaluate_finish_gate(&bundle, None, true);
        assert_eq!(dec.resolved_status, RunStatus::Passed);
        let card = render_verdict_markdown(&bundle);
        assert!(card.contains("(2 records)"));

        bundle.assertions.push(assertion(
            3,
            "side_effect",
            AssertionStatus::Failed,
            Evaluator::Auto,
        ));
        let dec = evaluate_finish_gate(&bundle, None, true);
        assert_eq!(dec.resolved_status, RunStatus::Failed);
        assert_eq!(dec.failed_criteria, vec!["side_effect"]);
    }

    #[test]
    fn required_evaluator_rejects_agent_self_attestation() {
        let mut bundle = sample_bundle(Tier::Strict);
        bundle.spec.criteria[0].required_evaluator = Some(Evaluator::Auto);
        let dec = evaluate_finish_gate(&bundle, None, true);
        assert_eq!(dec.resolved_status, RunStatus::Incomplete);
        assert_eq!(dec.insufficient_evaluator, vec!["main"]);
        bundle.assertions.push(assertion(
            9,
            "main",
            AssertionStatus::Passed,
            Evaluator::Auto,
        ));
        let dec = evaluate_finish_gate(&bundle, None, true);
        assert_eq!(dec.resolved_status, RunStatus::Passed);
    }

    #[test]
    fn exit_codes_map_statuses() {
        assert_eq!(RunStatus::Passed.exit_code(), 0);
        assert_eq!(RunStatus::Failed.exit_code(), 1);
        assert_eq!(RunStatus::NeedsReview.exit_code(), 2);
        assert_eq!(RunStatus::Incomplete.exit_code(), 3);
        assert_eq!(RunStatus::Aborted.exit_code(), 3);
    }

    #[test]
    fn seal_digest_is_stable_and_detects_changes() {
        let bundle = sample_bundle(Tier::Quick);
        let a = compute_seal_digest(&bundle);
        let b = compute_seal_digest(&bundle.clone());
        assert_eq!(a, b);
        assert!(a.starts_with("sha256:"));
        let mut tampered = bundle.clone();
        tampered.assertions[0].status = AssertionStatus::Failed;
        assert_ne!(a, compute_seal_digest(&tampered));
        let mut pinned = bundle.clone();
        pinned.run.pinned = true;
        pinned.run.updated_at = "2030-01-01T00:00:00.000Z".into();
        assert_eq!(a, compute_seal_digest(&pinned));
        assert_eq!(
            canonical_json(&json!({"b": 1, "a": [true, {"d": null, "c": "x"}]})),
            r#"{"a":[true,{"c":"x","d":null}],"b":1}"#
        );
    }

    #[test]
    fn mode_is_free_form_but_validated() {
        assert_eq!(validate_mode("Staging").unwrap(), "staging");
        assert_eq!(validate_mode("ci-linux.x64").unwrap(), "ci-linux.x64");
        assert!(validate_mode("").is_err());
        assert!(validate_mode("-dev").is_err());
        assert!(validate_mode("prod env").is_err());
    }

    #[test]
    fn external_sanitizer_covers_common_secret_shapes() {
        let input = concat!(
            "Authorization: Bearer abcdefghijklmnop ",
            "password=hunter22 api_key: \"k-123456\" ",
            "AKIAABCDEFGHIJKLMNOP ",
            "see /var/folders/xy/T/run.log and ~/secrets/a.txt ",
            "internal http://10.0.0.5:8080/admin public https://example.com/tmp/report ",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----"
        );
        let out = sanitize_external_text(input, &[]);
        assert!(!out.contains("abcdefghijklmnop"), "{out}");
        assert!(!out.contains("hunter22"), "{out}");
        assert!(!out.contains("k-123456"), "{out}");
        assert!(!out.contains("AKIAABCDEFGHIJKLMNOP"), "{out}");
        assert!(!out.contains("/var/folders"), "{out}");
        assert!(!out.contains("~/secrets"), "{out}");
        assert!(!out.contains("10.0.0.5"), "{out}");
        assert!(!out.contains("MIIB"), "{out}");
        assert!(out.contains("https://example.com/tmp/report"), "{out}");
        assert!(out.contains("[internal-url]"), "{out}");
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
