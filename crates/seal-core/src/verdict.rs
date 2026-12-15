use crate::model::{AssertionStatus, LinkRecord, RedFlagSeverity, RunBundle, RunStatus};
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    !v4.is_loopback()
        && !v4.is_unspecified()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_multicast()
        && !v4.is_broadcast()
        && !v4.is_documentation()
        && !matches!(v4.octets(), [100, 64..=127, _, _])
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    !v6.is_loopback()
        && !v6.is_unspecified()
        && !v6.is_unique_local()
        && !v6.is_unicast_link_local()
        && !v6.is_multicast()
        && v6.to_ipv4_mapped().is_none_or(is_public_ipv4)
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

pub fn dedup_links(links: &[LinkRecord]) -> Vec<&LinkRecord> {
    let mut seen: HashSet<(&str, &str, &str)> = HashSet::new();
    let mut unique = Vec::with_capacity(links.len());
    for link in links {
        if seen.insert((&link.kind, &link.label, &link.url)) {
            unique.push(link);
        }
    }
    unique
}

pub fn is_external_public_url(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
    else {
        return false;
    };
    if rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, suffix)) = after_open.split_once(']') else {
            return false;
        };
        if !suffix.is_empty() && !suffix.strip_prefix(':').is_some_and(is_valid_port) {
            return false;
        }
        return ipv6.parse::<Ipv6Addr>().is_ok_and(is_public_ipv6);
    }
    let host_raw = match authority.split_once(':') {
        Some((h, port)) => {
            if !is_valid_port(port) {
                return false;
            }
            h
        }
        None => authority,
    };
    let host = host_raw.trim_end_matches('.');
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localdomain")
        || host.ends_with(".lan")
    {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_public_ipv4(v4),
            IpAddr::V6(v6) => is_public_ipv6(v6),
        };
    }
    host.contains('.')
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0usize;
    while size >= 1024.0 && unit + 1 < UNITS.len() {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn status_badge(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Passed => "PASSED",
        RunStatus::Failed => "FAILED",
        RunStatus::NeedsReview => "NEEDS_REVIEW",
        RunStatus::Aborted => "ABORTED",
        RunStatus::Incomplete => "INCOMPLETE",
        RunStatus::Running => "RUNNING",
    }
}

fn compact_value(v: &Value, max_chars: usize) -> String {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Null => "—".to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    let single = text.replace('\n', " ");
    let chars: Vec<char> = single.chars().collect();
    if chars.len() <= max_chars {
        single
    } else {
        let mut s: String = chars[..max_chars.saturating_sub(1)].iter().collect();
        s.push('…');
        s
    }
}

pub fn render_verdict_markdown(bundle: &RunBundle) -> String {
    let run = &bundle.run;
    let mut out = String::new();

    out.push_str(&format!(
        "### [{}] {} (`{}`)\n\n",
        status_badge(run.status),
        run.title,
        run.id
    ));

    let git_part = match (&run.git_branch, &run.git_head) {
        (Some(b), Some(h)) => {
            let short = &h[..h.len().min(9)];
            if run.git_dirty {
                format!("{b}@{short} (dirty)")
            } else {
                format!("{b}@{short}")
            }
        }
        (None, Some(h)) => h[..h.len().min(9)].to_string(),
        _ => "no-git".to_string(),
    };
    let env_part = run.env_summary.as_deref().unwrap_or("—");
    out.push_str(&format!(
        "- **Baseline & Env**: `{}` · `{}` · `{}` · `{}` · {} · stored {}\n",
        run.service,
        run.mode,
        run.tier,
        git_part,
        env_part,
        format_bytes(bundle.storage.stored_bytes)
    ));

    if let Some(summary) = &run.summary
        && !summary.trim().is_empty()
    {
        out.push_str(&format!("- **Summary**: {}\n", summary.trim()));
    }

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

    if blockers.is_empty() && warnings.is_empty() {
        out.push_str("- **Red-Flag Gate**: 0 blockers, 0 warnings\n");
    } else {
        out.push_str(&format!(
            "- **Red-Flag Gate**: **{} blockers**, {} warnings\n",
            blockers.len(),
            warnings.len()
        ));
        for f in &blockers {
            let ev = if f.evidence.is_null() || f.evidence == Value::Object(Default::default()) {
                String::new()
            } else {
                format!(" (`{}`)", compact_value(&f.evidence, 100))
            };
            out.push_str(&format!(
                "  - [BLOCKER] `{}` ({}): {}{}\n",
                f.code, f.source, f.message, ev
            ));
        }
        for f in &warnings {
            let tag = if f.allowed_by_spec { "ALLOWED" } else { "WARN" };
            out.push_str(&format!(
                "  - [{}] `{}` ({}): {}\n",
                tag, f.code, f.source, f.message
            ));
        }
    }

    if !bundle.assertions.is_empty() {
        out.push_str("\n| Criterion | Status | Evaluator | Observed |\n|---|---|---|---|\n");
        for a in &bundle.assertions {
            let st = match a.status {
                AssertionStatus::Passed => "passed",
                AssertionStatus::Failed => "**FAILED**",
                AssertionStatus::Skipped => "skipped",
            };
            out.push_str(&format!(
                "| `{}` {} | {} | `{}` | {} |\n",
                a.criterion_id,
                a.name.replace('|', "\\|"),
                st,
                a.evaluator,
                compact_value(&a.actual, 90).replace('|', "\\|")
            ));
        }
    }

    let unique_links = dedup_links(&bundle.links);
    if !unique_links.is_empty() {
        out.push_str("\n- **Links**: ");
        let joined: Vec<String> = unique_links
            .iter()
            .map(|l| format!("[{}]({})", l.label, l.url))
            .collect();
        out.push_str(&joined.join(" · "));
        out.push('\n');
    }

    out.push_str(&format!(
        "- **Black-Box**: `seal show {}` · `seal export {} --html /tmp/{}.html`\n",
        run.id, run.id, run.id
    ));
    out
}

pub fn sanitize_external_text(input: &str, extra_redactions: &[String]) -> String {
    static BASE_RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let base_rules = BASE_RULES.get_or_init(|| {
        vec![
            (
                Regex::new(r"(?i)\b(?:Bearer|token)\s+[A-Za-z0-9._\-]{12,}").unwrap(),
                "[REDACTED_TOKEN]",
            ),
            (
                Regex::new(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
                    .unwrap(),
                "[REDACTED_JWT]",
            ),
            (
                Regex::new(r"\b(?:sk|pk|ghp|gho|xoxb|xoxp)[-_][A-Za-z0-9_\-]{12,}\b").unwrap(),
                "[REDACTED_KEY]",
            ),
            (
                Regex::new(r"/(?:Users|home|private/tmp|tmp)/[^\s`'\x22),;]+").unwrap(),
                "[local-path]",
            ),
        ]
    });

    let mut out = input.to_string();
    for (re, replacement) in base_rules {
        out = re.replace_all(&out, *replacement).into_owned();
    }
    for term in extra_redactions {
        let trimmed = term.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(re) = Regex::new(&format!("(?i){}", regex::escape(trimmed))) {
            out = re.replace_all(&out, "[redacted]").into_owned();
        }
    }
    out
}

pub fn render_external_report(bundle: &RunBundle, extra_redactions: &[String]) -> String {
    let run = &bundle.run;
    let mut out = String::new();

    out.push_str(&format!(
        "## Verification Report: {}\n\n",
        sanitize_external_text(&run.title, extra_redactions)
    ));
    out.push_str(&format!("- **Status**: `{}`\n", run.status));
    out.push_str(&format!(
        "- **Service / Mode**: `{}` (`{}`)\n",
        run.service, run.mode
    ));
    if let Some(head) = &run.git_head {
        let short = &head[..head.len().min(9)];
        out.push_str(&format!("- **Commit**: `{short}`\n"));
    }

    if let Some(summary) = &run.summary
        && !summary.trim().is_empty()
    {
        out.push_str(&format!(
            "- **Summary**: {}\n",
            sanitize_external_text(summary.trim(), extra_redactions)
        ));
    }

    let blockers: Vec<_> = bundle
        .red_flags
        .iter()
        .filter(|f| f.severity == RedFlagSeverity::Blocker && !f.allowed_by_spec)
        .collect();
    if !blockers.is_empty() {
        out.push_str("\n### Red Flags\n");
        for f in blockers {
            out.push_str(&format!(
                "- `{}`: {}\n",
                f.code,
                sanitize_external_text(&f.message, extra_redactions)
            ));
        }
    }

    if !bundle.assertions.is_empty() {
        out.push_str("\n### Verification Results\n");
        for a in &bundle.assertions {
            out.push_str(&format!(
                "- **{}**: `{}` — {}\n",
                sanitize_external_text(&a.name, extra_redactions),
                a.status,
                sanitize_external_text(&compact_value(&a.actual, 140), extra_redactions)
            ));
        }
    }

    let ext_links: Vec<_> = dedup_links(&bundle.links)
        .into_iter()
        .filter_map(|l| {
            let url = l.url.trim();
            if is_external_public_url(url) && sanitize_external_text(url, extra_redactions) == url {
                Some((l, url))
            } else {
                None
            }
        })
        .collect();
    if !ext_links.is_empty() {
        out.push_str("\n### References\n");
        for (l, url) in ext_links {
            out.push_str(&format!(
                "- [{}]({})\n",
                sanitize_external_text(&l.label, extra_redactions),
                url
            ));
        }
    }

    out
}
