use seal_core::digest::short_digest;
use seal_core::model::{AssertionStatus, RedFlagSeverity, RunBundle, RunStatus, latest_assertions};
use seal_core::verdict::format_bytes;
use seal_store::{SealStore, StoreResult};
use std::fs;
use std::path::Path;

const MAX_INLINE_PREVIEW_BYTES: usize = 65_536;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn preview_blob(store: &SealStore, sha: &str, max_bytes: usize) -> String {
    match store.get_blob_bytes(sha) {
        Ok(bytes) => {
            let truncated = bytes.len() > max_bytes;
            let slice = if truncated {
                &bytes[..max_bytes]
            } else {
                &bytes[..]
            };
            let mut text = String::from_utf8_lossy(slice).into_owned();
            if truncated {
                text.push_str(&format!(
                    "\n\n... [truncated: showing {} of {}] ...",
                    format_bytes(max_bytes as u64),
                    format_bytes(bytes.len() as u64)
                ));
            }
            text
        }
        Err(e) => format!("[unable to load blob {sha}: {e}]"),
    }
}

fn status_class(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Passed => "passed",
        RunStatus::Failed => "failed",
        RunStatus::NeedsReview => "review",
        RunStatus::Aborted | RunStatus::Incomplete => "warn",
        RunStatus::Running => "running",
    }
}

pub fn render_single_file_html(store: &SealStore, bundle: &RunBundle) -> String {
    let run = &bundle.run;
    let blockers: Vec<_> = bundle
        .red_flags
        .iter()
        .filter(|f| f.severity == RedFlagSeverity::Blocker && !f.allowed_by_spec)
        .collect();
    let warnings: Vec<_> = bundle
        .red_flags
        .iter()
        .filter(|f| f.severity == RedFlagSeverity::Warning || f.allowed_by_spec)
        .collect();

    let git_label = match (&run.git_branch, &run.git_head) {
        (Some(b), Some(h)) => format!(
            "{b}@{}{}",
            &h[..h.len().min(9)],
            if run.git_dirty { " (dirty)" } else { "" }
        ),
        (None, Some(h)) => h[..h.len().min(9)].to_string(),
        _ => "no-git".to_string(),
    };

    let mut html = String::with_capacity(16_384);
    html.push_str(&format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>[{status}] {title} — seal</title>
<style>
:root {{
  --bg: #0f1115; --card: #171a21; --border: #262b36; --fg: #e6edf3; --muted: #8b949e;
  --green: #2ea043; --red: #f85149; --amber: #d29922; --blue: #58a6ff; --code: #0d1117;
}}
@media (prefers-color-scheme: light) {{
  :root {{
    --bg: #f6f8fa; --card: #ffffff; --border: #d0d7de; --fg: #1f2328; --muted: #656d76;
    --green: #1a7f37; --red: #cf222e; --amber: #9a6700; --blue: #0969da; --code: #f3f4f6;
  }}
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--fg); }}
.wrap {{ max-width: 1080px; margin: 0 auto; padding: 24px 20px 64px; }}
.header {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; }}
.top {{ display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }}
h1 {{ font-size: 19px; margin: 0; font-weight: 650; }}
.badge {{ display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; color: #fff; }}
.badge.passed {{ background: var(--green); }}
.badge.failed {{ background: var(--red); }}
.badge.review {{ background: var(--amber); }}
.badge.warn {{ background: var(--amber); }}
.badge.running {{ background: var(--blue); }}
.meta {{ margin-top: 10px; color: var(--muted); font-size: 13px; display: flex; flex-wrap: wrap; gap: 8px 16px; }}
.meta code {{ background: var(--code); padding: 1px 6px; border-radius: 4px; color: var(--fg); }}
.summary {{ margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--border); }}
.card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; margin-bottom: 16px; }}
.card h2 {{ font-size: 15px; margin: 0 0 12px; }}
.gate-ok {{ border-left: 4px solid var(--green); }}
.gate-bad {{ border-left: 4px solid var(--red); }}
.flag {{ padding: 8px 10px; border-radius: 6px; background: var(--code); margin-bottom: 8px; border-left: 3px solid var(--red); }}
.flag.warn {{ border-left-color: var(--amber); }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ color: var(--muted); font-weight: 600; }}
.pill {{ display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
.pill.passed {{ background: rgba(46,160,67,.18); color: var(--green); }}
.pill.failed {{ background: rgba(248,81,73,.18); color: var(--red); }}
.pill.skipped {{ background: rgba(210,153,34,.18); color: var(--amber); }}
details {{ border: 1px solid var(--border); border-radius: 8px; margin-bottom: 8px; overflow: hidden; }}
summary {{ cursor: pointer; padding: 9px 12px; background: var(--code); font-weight: 500; display: flex; justify-content: space-between; gap: 12px; }}
pre {{ margin: 0; padding: 12px; background: var(--code); overflow-x: auto; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; white-space: pre-wrap; word-break: break-word; }}
.links {{ display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }}
.links a {{ color: var(--blue); text-decoration: none; padding: 4px 10px; border: 1px solid var(--border); border-radius: 6px; font-size: 12px; }}
.links a:hover {{ border-color: var(--blue); }}
.muted {{ color: var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
<div class="header">
  <div class="top">
    <span class="badge {cls}">{status}</span>
    <h1>{title}</h1>
  </div>
  <div class="meta">
    <span>ID: <code>{id}</code></span>
    <span>Service: <code>{service}</code></span>
    <span>Category: <code>{cat}</code></span>
    <span>Mode: <code>{mode}</code> / <code>{tier}</code></span>
    <span>Git: <code>{git}</code></span>
    <span>Env: {env}</span>
    <span>Storage: <code>{stored}</code> (raw {raw}, {blobs} blobs)</span>
    <span>Seal: <code>{seal}</code></span>
  </div>
"#,
        status = esc(run.status.as_str()),
        cls = status_class(run.status),
        title = esc(&run.title),
        id = esc(&run.id),
        service = esc(&run.service),
        cat = esc(&run.category_id),
        mode = esc(run.mode.as_str()),
        tier = esc(run.tier.as_str()),
        git = esc(&git_label),
        env = esc(run.env_summary.as_deref().unwrap_or("—")),
        stored = esc(&format_bytes(bundle.storage.stored_bytes)),
        raw = esc(&format_bytes(bundle.storage.raw_bytes)),
        blobs = bundle.storage.blob_count,
        seal = esc(
            &run
                .seal_digest
                .as_deref()
                .map(short_digest)
                .unwrap_or_else(|| "unsealed".to_string())
        ),
    ));

    if let Some(summary) = &run.summary {
        html.push_str(&format!(
            "  <div class=\"summary\"><strong>Summary:</strong> {}</div>\n",
            esc(summary)
        ));
    }

    let unique_links = seal_core::verdict::dedup_links(&bundle.links);
    if !unique_links.is_empty() {
        html.push_str("  <div class=\"links\">\n");
        for l in &unique_links {
            let lower = l.url.trim().to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                html.push_str(&format!(
                    "    <a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">[{}] {}</a>\n",
                    esc(l.url.trim()),
                    esc(&l.kind),
                    esc(&l.label)
                ));
            } else {
                html.push_str(&format!(
                    "    <span class=\"muted\" title=\"{}\">[{}] {}</span>\n",
                    esc(&l.url),
                    esc(&l.kind),
                    esc(&l.label)
                ));
            }
        }
        html.push_str("  </div>\n");
    }
    html.push_str("</div>\n");

    let gate_cls = if blockers.is_empty() {
        "card gate-ok"
    } else {
        "card gate-bad"
    };
    html.push_str(&format!(
        "<div class=\"{gate_cls}\">\n<h2>Red-Flag Gate ({} blockers, {} warnings)</h2>\n",
        blockers.len(),
        warnings.len()
    ));
    if blockers.is_empty() && warnings.is_empty() {
        html.push_str(
            "<div class=\"muted\">All automatic invariants passed with zero red flags.</div>\n",
        );
    } else {
        for f in &blockers {
            let ev = serde_json::to_string_pretty(&f.evidence).unwrap_or_default();
            html.push_str(&format!(
                "<div class=\"flag\"><strong>[BLOCKER] {}</strong> <span class=\"muted\">({})</span> — {}<pre>{}</pre></div>\n",
                esc(&f.code),
                esc(&f.source),
                esc(&f.message),
                esc(&ev)
            ));
        }
        for f in &warnings {
            let tag = if f.allowed_by_spec { "ALLOWED" } else { "WARN" };
            html.push_str(&format!(
                "<div class=\"flag warn\"><strong>[{}] {}</strong> <span class=\"muted\">({})</span> — {}</div>\n",
                tag,
                esc(&f.code),
                esc(&f.source),
                esc(&f.message)
            ));
        }
    }
    html.push_str("</div>\n");

    html.push_str("<div class=\"card\">\n<h2>Assertions</h2>\n");
    if bundle.assertions.is_empty() {
        html.push_str("<div class=\"muted\">No assertions recorded.</div>\n");
    } else {
        html.push_str("<table><thead><tr><th>Criterion</th><th>Status</th><th>Evaluator</th><th>Observed</th></tr></thead><tbody>\n");
        let latest_ids: Vec<i64> = latest_assertions(&bundle.assertions)
            .iter()
            .map(|a| a.id)
            .collect();
        for a in &bundle.assertions {
            let pill = match a.status {
                AssertionStatus::Passed => "passed",
                AssertionStatus::Failed => "failed",
                AssertionStatus::Skipped => "skipped",
            };
            let superseded = if latest_ids.contains(&a.id) {
                ""
            } else {
                " <span class=\"muted\">(superseded)</span>"
            };
            let actual_s = serde_json::to_string(&a.actual).unwrap_or_default();
            html.push_str(&format!(
                "<tr><td><code>{}</code> {}{}</td><td><span class=\"pill {}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td></tr>\n",
                esc(&a.criterion_id),
                esc(&a.name),
                superseded,
                pill,
                esc(a.status.as_str()),
                esc(a.evaluator.as_str()),
                esc(&actual_s)
            ));
        }
        html.push_str("</tbody></table>\n");
    }
    html.push_str("</div>\n");

    html.push_str(&format!(
        "<div class=\"card\">\n<h2>Execution Steps ({})</h2>\n",
        bundle.steps.len()
    ));
    for step in &bundle.steps {
        let dur = step
            .duration_ms
            .map(|ms| format!("{:.2}s", ms as f64 / 1000.0))
            .unwrap_or_else(|| "—".into());
        let rc = step
            .exit_code
            .map(|c| format!("rc={c}"))
            .unwrap_or_else(|| "running".into());
        html.push_str(&format!(
            "<details><summary><span>#{} {} <span class=\"muted\">({})</span></span><span class=\"muted\">{} · {} · out {} / err {}</span></summary>\n",
            step.seq,
            esc(&step.name),
            esc(step.status.as_str()),
            esc(&rc),
            esc(&dur),
            esc(&format_bytes(step.stdout_bytes)),
            esc(&format_bytes(step.stderr_bytes))
        ));
        html.push_str(&format!("<pre>$ {}</pre>\n", esc(&step.argv.join(" "))));
        if let Some(sha) = &step.stdout_blob_sha {
            let text = preview_blob(store, sha, MAX_INLINE_PREVIEW_BYTES);
            html.push_str(&format!("<pre>--- stdout ---\n{}</pre>\n", esc(&text)));
        }
        if let Some(sha) = &step.stderr_blob_sha {
            let text = preview_blob(store, sha, MAX_INLINE_PREVIEW_BYTES);
            html.push_str(&format!("<pre>--- stderr ---\n{}</pre>\n", esc(&text)));
        }
        html.push_str("</details>\n");
    }
    html.push_str("</div>\n");

    html.push_str("<div class=\"card\">\n<h2>Artifacts &amp; Baseline Diff</h2>\n");
    if let Some(diff_sha) = &run.diff_blob_sha {
        let diff_txt = preview_blob(store, diff_sha, MAX_INLINE_PREVIEW_BYTES);
        html.push_str(&format!(
            "<details><summary><span>worktree.diff</span><span class=\"muted\">{}</span></summary><pre>{}</pre></details>\n",
            esc(&diff_sha[..12]),
            esc(&diff_txt)
        ));
    }
    for art in &bundle.artifacts {
        html.push_str(&format!(
            "<details><summary><span>[{}] {}</span><span class=\"muted\">{} → {} ({})</span></summary>",
            esc(&art.kind),
            esc(&art.name),
            esc(&format_bytes(art.raw_bytes)),
            esc(&format_bytes(art.stored_bytes)),
            esc(&art.compression)
        ));
        if art.media_type.starts_with("text/") || art.media_type == "application/json" {
            let body = preview_blob(store, &art.blob_sha256, MAX_INLINE_PREVIEW_BYTES);
            html.push_str(&format!("<pre>{}</pre>", esc(&body)));
        } else {
            html.push_str(&format!(
                "<pre>Binary artifact ({}, sha256={})</pre>",
                esc(&art.media_type),
                esc(&art.blob_sha256)
            ));
        }
        html.push_str("</details>\n");
    }
    if run.diff_blob_sha.is_none() && bundle.artifacts.is_empty() {
        html.push_str("<div class=\"muted\">No diff or artifacts attached.</div>\n");
    }
    if !bundle.baseline_files.is_empty() {
        let rows: Vec<String> = bundle
            .baseline_files
            .iter()
            .map(|f| {
                let detail = match (&f.symlink_target, &f.sha256) {
                    (Some(t), _) => format!("symlink → {t}"),
                    (None, Some(sha)) => format!(
                        "{} · sha256 {}{}",
                        format_bytes(f.size),
                        &sha[..sha.len().min(12)],
                        if f.captured {
                            " · captured"
                        } else {
                            " · hash only"
                        }
                    ),
                    (None, None) => format_bytes(f.size),
                };
                format!("{}  ({})", f.path, detail)
            })
            .collect();
        html.push_str(&format!(
            "<details><summary><span>untracked files at baseline</span><span class=\"muted\">{}</span></summary><pre>{}</pre></details>\n",
            bundle.baseline_files.len(),
            esc(&rows.join("\n"))
        ));
    }
    html.push_str("</div>\n");

    let spec_pretty = serde_json::to_string_pretty(&bundle.spec).unwrap_or_default();
    html.push_str(&format!(
        "<div class=\"card\"><details><summary><span>Test Spec JSON</span><span class=\"muted\">{}</span></summary><pre>{}</pre></details></div>\n",
        esc(&run.spec_sha256[..12]),
        esc(&spec_pretty)
    ));

    html.push_str("</div></body></html>\n");
    html
}

pub fn export_single_file_html(
    store: &SealStore,
    bundle: &RunBundle,
    output: &Path,
) -> StoreResult<()> {
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let html = render_single_file_html(store, bundle);
    fs::write(output, html)?;
    Ok(())
}
