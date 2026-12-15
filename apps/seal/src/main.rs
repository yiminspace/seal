mod self_update;
mod updater;

use clap::{Args, Parser, Subcommand};
use seal_core::model::*;
use seal_core::spec::{build_quick_spec, placeholder_paths, spec_template, validate_spec_value};
use seal_core::verdict::{format_bytes, render_external_report, render_verdict_markdown};
use seal_runner::exec::{ExecOptions, run_exec};
use seal_runner::git::capture_git_baseline;
use seal_runner::html::export_single_file_html;
use seal_store::{BaselineFileInput, CreateRunInput, ListFilter, SealStore};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

const EXIT_ERROR: u8 = 4;

#[derive(Parser)]
#[command(
    name = "seal",
    version = env!("CARGO_PKG_VERSION"),
    about = "Real-chain verification black-box recorder & automatic red-flag gate (SQLite + CAS)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(
        about = "Start a new verification run (quick tier by default; pass --strict for full spec gate)"
    )]
    Start(StartArgs),
    #[command(about = "Scaffold or validate strict JSON test specs")]
    Spec {
        #[command(subcommand)]
        action: SpecAction,
    },
    #[command(about = "Execute a command, capture outputs into CAS, and stream @@SEAL directives")]
    Exec(ExecArgs),
    #[command(about = "Record a red flag (unallowed blockers prevent marking a run passed)")]
    Flag(FlagArgs),
    #[command(about = "Record an assertion against a spec criterion")]
    Assert(AssertArgs),
    #[command(about = "Append a structured event to the run")]
    Event(EventArgs),
    #[command(about = "Attach a file artifact (deduplicated & compressed in CAS)")]
    Artifact(ArtifactArgs),
    #[command(about = "Attach a reference link (trace / logs / pr / issue / report / other)")]
    Link(LinkArgs),
    #[command(about = "Update the one-line environment summary for a run")]
    Env(EnvArgs),
    #[command(
        about = "Finalize and seal a run through the red-flag gate, then print its Verdict Card"
    )]
    Finish(FinishArgs),
    #[command(about = "Recompute a sealed run's digest and re-hash its stored evidence")]
    Verify(VerifyArgs),
    #[command(about = "Print the compact Verdict Card for a run")]
    Verdict(VerdictArgs),
    #[command(about = "Render a report (use --external for secret-scrubbed Markdown)")]
    Report(ReportArgs),
    #[command(about = "Inspect steps, red flags, events, artifacts, or a raw CAS blob")]
    Show(ShowArgs),
    #[command(about = "List runs from SQLite with deduplicated storage stats")]
    List(ListArgs),
    #[command(about = "Pin or unpin a run to protect it from pruning")]
    Pin(PinArgs),
    #[command(about = "Export a self-contained single-file HTML report")]
    Export(ExportArgs),
    #[command(about = "Prune expired unpinned runs and garbage-collect orphan CAS blobs")]
    Prune(PruneArgs),
    #[command(about = "Update managed native binary from GitHub Releases")]
    Update,
    #[command(
        about = "Self-update installed binary from a local source checkout or manage post-merge hook"
    )]
    SelfUpdate(self_update::SelfUpdateArgs),
    #[command(about = "Show version, build git SHA, and SQLite home path")]
    Version,
}

#[derive(Args)]
struct StartArgs {
    #[arg(help = "Run title (can also be passed via --name)")]
    title: Option<String>,
    #[arg(long = "name", hide = true)]
    name_flag: Option<String>,
    #[arg(
        long,
        help = "Target service name (required in quick mode if --spec is omitted)"
    )]
    service: Option<String>,
    #[arg(
        long,
        default_value = "local",
        help = "Free-form environment label (e.g. local, dev, staging, ci)"
    )]
    mode: String,
    #[arg(long, help = "Enable strict formal-acceptance mode (requires --spec)")]
    strict: bool,
    #[arg(long, help = "Path to a JSON test spec file")]
    spec: Option<PathBuf>,
    #[arg(long, help = "Allow template placeholders in spec (not recommended)")]
    allow_placeholders: bool,
    #[arg(
        long,
        alias = "repository",
        help = "Repository or worktree path for baseline capture"
    )]
    repo: Option<PathBuf>,
    #[arg(long, help = "Category ID override in quick mode")]
    category: Option<String>,
    #[arg(long, help = "Hot group ID for grouping multi-attempt debugging runs")]
    hot_group: Option<String>,
    #[arg(long, help = "Previous run ID in the same debugging loop")]
    previous_run: Option<String>,
    #[arg(
        long = "expect",
        help = "Quick-mode expected observable behavior (repeatable)"
    )]
    expects: Vec<String>,
    #[arg(
        long = "forbid",
        help = "Quick-mode forbidden side effect (repeatable)"
    )]
    forbids: Vec<String>,
    #[arg(
        long = "allow-flag",
        help = "Red-flag code explicitly allowed for this run (repeatable)"
    )]
    allow_flags: Vec<String>,
    #[arg(long = "env", help = "One-line human-readable environment summary")]
    env_summary: Option<String>,
    #[arg(long = "label", help = "Key=value label (repeatable)")]
    labels: Vec<String>,
    #[arg(long, help = "Extra JSON object metadata")]
    metadata: Option<String>,
    #[arg(long, help = "Print only the new run_id")]
    id_only: bool,
}

#[derive(Subcommand)]
enum SpecAction {
    #[command(about = "Generate a strict JSON test spec skeleton")]
    Init {
        path: PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        service: Option<String>,
        #[arg(long, default_value_t = 1)]
        criteria: usize,
        #[arg(long)]
        force: bool,
    },
    #[command(about = "Validate a JSON test spec (rejects placeholders and reserved IDs)")]
    Validate {
        path: PathBuf,
        #[arg(long)]
        allow_placeholders: bool,
    },
}

#[derive(Args)]
struct ExecArgs {
    #[arg(long)]
    run: Option<String>,
    #[arg(long, default_value = "exec")]
    name: String,
    #[arg(long)]
    timeout: Option<u64>,
    #[arg(long)]
    cwd: Option<PathBuf>,
    #[arg(long)]
    quiet: bool,
    #[arg(long)]
    correlation: Option<String>,
    #[arg(
        long,
        default_value_t = 0,
        help = "Exit code that counts as success for this step"
    )]
    expect_exit: i32,
    #[arg(
        long,
        help = "Record a non-matching exit or timeout as a warning instead of a blocker"
    )]
    allow_fail: bool,
    #[arg(
        long,
        help = "Inherit stdin and stay in the terminal's process group (no group kill on timeout)"
    )]
    interactive: bool,
    #[arg(last = true, required = true)]
    cmd: Vec<String>,
}

#[derive(Args)]
struct FlagArgs {
    #[arg(long)]
    run: Option<String>,
    #[arg(help = "Red flag code (e.g. http_5xx, timeout, stale_commit)")]
    code: String,
    #[arg(long, default_value = "blocker")]
    severity: String,
    #[arg(long = "msg", alias = "message")]
    msg: String,
    #[arg(long)]
    evidence: Option<String>,
    #[arg(long, default_value = "cli")]
    source: String,
}

#[derive(Args)]
struct AssertArgs {
    #[arg(long)]
    run: Option<String>,
    #[arg(help = "Criterion ID (can also be passed via --criterion)")]
    criterion: Option<String>,
    #[arg(long = "criterion", hide = true)]
    criterion_flag: Option<String>,
    #[arg(long)]
    status: String,
    #[arg(long, help = "Actual observed value (valid JSON or plain text string)")]
    actual: String,
    #[arg(long, default_value = "agent")]
    evaluator: String,
    #[arg(long)]
    source: Option<String>,
    #[arg(long)]
    details: Option<String>,
}

#[derive(Args)]
struct EventArgs {
    #[arg(long)]
    run: Option<String>,
    #[arg(help = "Event type (can also be passed via --type)")]
    event_type: Option<String>,
    #[arg(long = "type", hide = true)]
    type_flag: Option<String>,
    #[arg(long, alias = "data")]
    payload: Option<String>,
    #[arg(long, default_value = "cli")]
    source: String,
    #[arg(long)]
    correlation: Option<String>,
}

#[derive(Args)]
struct ArtifactArgs {
    #[arg(long)]
    run: Option<String>,
    file: PathBuf,
    #[arg(long)]
    name: Option<String>,
    #[arg(long, default_value = "file")]
    kind: String,
    #[arg(long)]
    media_type: Option<String>,
    #[arg(long)]
    correlation: Option<String>,
}

#[derive(Args)]
struct LinkArgs {
    #[arg(long)]
    run: Option<String>,
    #[arg(help = "Link kind: trace | logs | pr | issue | report | other")]
    kind: String,
    label: String,
    url: String,
}

#[derive(Args)]
struct EnvArgs {
    #[arg(long)]
    run: Option<String>,
    summary: String,
}

#[derive(Args)]
struct FinishArgs {
    #[arg(long)]
    run: Option<String>,
    #[arg(
        long,
        help = "Explicit status: passed | failed | needs_review | aborted | incomplete"
    )]
    status: Option<String>,
    #[arg(
        long,
        conflicts_with = "status",
        help = "Automatically resolve final status from assertions + red-flag gate"
    )]
    auto: bool,
    #[arg(long)]
    summary: Option<String>,
    #[arg(
        long,
        help = "Skip re-capturing the git baseline at finish (recorded as a warning)"
    )]
    skip_baseline_check: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerifyArgs {
    run_id: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerdictArgs {
    run_id: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ReportArgs {
    run_id: Option<String>,
    #[arg(
        long,
        help = "Sanitize secrets, local paths, localhost and non-HTTP(S) URLs, and redaction terms"
    )]
    external: bool,
    #[arg(
        long = "redact",
        help = "Additional case-insensitive terms to redact (repeatable; also reads SEAL_REDACT_TERMS)"
    )]
    redact: Vec<String>,
}

#[derive(Args)]
struct ShowArgs {
    run_id: Option<String>,
    #[arg(long)]
    steps: bool,
    #[arg(long)]
    flags: bool,
    #[arg(long)]
    events: bool,
    #[arg(long)]
    event_type: Option<String>,
    #[arg(long, default_value_t = 30)]
    tail: usize,
    #[arg(long, help = "Print raw UTF-8 content of a stored CAS blob by sha256")]
    blob: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ListArgs {
    #[arg(long)]
    service: Option<String>,
    #[arg(long)]
    status: Option<String>,
    #[arg(long)]
    mode: Option<String>,
    #[arg(long)]
    hot_group: Option<String>,
    #[arg(long)]
    label: Option<String>,
    #[arg(long)]
    pinned: bool,
    #[arg(long, default_value_t = 25)]
    limit: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct PinArgs {
    run_id: Option<String>,
    #[arg(long)]
    unpin: bool,
}

#[derive(Args)]
struct ExportArgs {
    run_id: Option<String>,
    #[arg(long)]
    html: PathBuf,
}

#[derive(Args)]
struct PruneArgs {
    #[arg(long, default_value = "14d")]
    older_than: String,
    #[arg(long, default_value_t = 20)]
    keep_recent: usize,
    #[arg(long)]
    include_pinned: bool,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    json: bool,
}

fn parse_labels(raw: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for item in raw {
        let Some((k, v)) = item.split_once('=') else {
            return Err(format!("invalid --label '{item}' (expected key=value)"));
        };
        let k = k.trim();
        if k.is_empty() {
            return Err(format!("empty label key in '{item}'"));
        }
        map.insert(k.to_string(), v.trim().to_string());
    }
    Ok(map)
}

fn parse_duration_days(raw: &str) -> Result<f64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(v) = s.strip_suffix('d') {
        v.parse::<f64>()
            .map_err(|e| format!("invalid duration '{raw}': {e}"))
    } else if let Some(v) = s.strip_suffix('h') {
        v.parse::<f64>()
            .map(|h| h / 24.0)
            .map_err(|e| format!("invalid duration '{raw}': {e}"))
    } else {
        s.parse::<f64>()
            .map_err(|e| format!("invalid duration '{raw}': {e}"))
    }
}

fn resolve_target_run(
    store: &SealStore,
    explicit: Option<&str>,
    allow_latest: bool,
) -> Result<String, String> {
    match store.resolve_run_id(explicit) {
        Ok(id) => Ok(id),
        Err(_) if allow_latest && explicit.is_none() => {
            let latest = store
                .latest_run_id()
                .map_err(|err| err.to_string())?
                .ok_or_else(|| "no runs recorded yet".to_string())?;
            eprintln!("seal: no run id given; using latest run {latest}");
            Ok(latest)
        }
        Err(e) => Err(e.to_string()),
    }
}

fn step_identity(store: &SealStore, run_id: &str) -> Option<String> {
    let step_id = std::env::var("SEAL_STEP_ID").ok()?;
    let token = std::env::var("SEAL_STEP_TOKEN").ok()?;
    match store.verify_step_token(run_id, step_id.trim(), token.trim()) {
        Ok(true) => Some(step_id.trim().to_string()),
        _ => None,
    }
}

fn baseline_inputs(baseline: &seal_runner::git::GitBaseline) -> Vec<BaselineFileInput> {
    baseline
        .untracked_files
        .iter()
        .map(|f| BaselineFileInput {
            record: f.record.clone(),
            content: f.content.clone(),
        })
        .collect()
}

fn record_seal_flag(
    store: &SealStore,
    run_id: &str,
    code: &str,
    severity: RedFlagSeverity,
    msg: &str,
    evidence: Value,
) -> Result<(), String> {
    if store
        .has_red_flag(run_id, code, &evidence)
        .map_err(|e| e.to_string())?
    {
        return Ok(());
    }
    let rf = store
        .add_red_flag(run_id, None, code, severity, msg, &evidence, "seal")
        .map_err(|e| e.to_string())?;
    let tag = if rf.allowed_by_spec {
        "ALLOWED"
    } else {
        rf.severity.as_str()
    };
    eprintln!("[seal][flag:{tag}] {code}: {msg}");
    Ok(())
}

fn check_baseline_drift(store: &SealStore, run: &RunRecord) -> Result<(), String> {
    let Some(repo) = run.repo_path.as_deref() else {
        return Ok(());
    };
    if run.baseline_tracked_sha.is_none() {
        return Ok(());
    }
    let current = match capture_git_baseline(Path::new(repo)) {
        Ok(b) => b,
        Err(err) => {
            return record_seal_flag(
                store,
                &run.id,
                "baseline_unavailable",
                RedFlagSeverity::Blocker,
                &format!("could not re-capture baseline at finish: {err}"),
                json!({"repo": repo}),
            );
        }
    };
    store
        .append_event(
            &run.id,
            None,
            "baseline.finish",
            "seal",
            &json!({
                "head": current.head,
                "tracked_sha": current.tracked_sha,
                "untracked_sha": current.untracked_sha,
            }),
            &Value::Object(Default::default()),
        )
        .map_err(|e| e.to_string())?;
    if current.tracked_sha != run.baseline_tracked_sha {
        record_seal_flag(
            store,
            &run.id,
            "baseline_drift",
            RedFlagSeverity::Blocker,
            "HEAD or tracked changes differ from the baseline frozen at start; evidence may not match the code under test",
            json!({
                "start_head": run.git_head,
                "finish_head": current.head,
                "start_tracked_sha": run.baseline_tracked_sha,
                "finish_tracked_sha": current.tracked_sha,
            }),
        )?;
    }
    if run.baseline_untracked_sha.is_some() && current.untracked_sha != run.baseline_untracked_sha {
        record_seal_flag(
            store,
            &run.id,
            "baseline_untracked_changed",
            RedFlagSeverity::Warning,
            "untracked files changed since the baseline was frozen",
            json!({
                "start_untracked_sha": run.baseline_untracked_sha,
                "finish_untracked_sha": current.untracked_sha,
            }),
        )?;
    }
    Ok(())
}

fn run_cli(cli: Cli) -> Result<i32, String> {
    match cli.command {
        Commands::Version => {
            let home = SealStore::default_home();
            println!(
                "seal {} (git: {}, source: {}, db: {})",
                env!("CARGO_PKG_VERSION"),
                env!("SEAL_GIT_SHA"),
                env!("SEAL_BUILD_SOURCE_DIR"),
                home.join("seal.sqlite3").display()
            );
            Ok(0)
        }
        Commands::Update => {
            updater::update_now()?;
            Ok(0)
        }
        Commands::SelfUpdate(args) => {
            self_update::run_self_update(&args)?;
            Ok(0)
        }
        Commands::Spec { action } => match action {
            SpecAction::Init {
                path,
                id,
                name,
                service,
                criteria,
                force,
            } => {
                if path.exists() && !force {
                    return Err(format!(
                        "file already exists: {} (pass --force to overwrite)",
                        path.display()
                    ));
                }
                let derived_id = id.unwrap_or_else(|| {
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("spec")
                        .trim_end_matches(".test-spec")
                        .trim_end_matches(".spec");
                    stem.to_string()
                });
                let tpl =
                    spec_template(&derived_id, name.as_deref(), service.as_deref(), criteria)?;
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let json_str = serde_json::to_string_pretty(&tpl).map_err(|e| e.to_string())?;
                fs::write(&path, format!("{json_str}\n")).map_err(|e| e.to_string())?;
                println!(
                    "Created spec template at {} (id={}, criteria={})",
                    path.display(),
                    tpl.id,
                    tpl.criteria.len()
                );
                Ok(0)
            }
            SpecAction::Validate {
                path,
                allow_placeholders,
            } => {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                let val: Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("invalid JSON ({}): {e}", path.display()))?;
                let spec =
                    validate_spec_value(&val, allow_placeholders).map_err(|e| e.to_string())?;
                let ids: Vec<&str> = spec.criteria.iter().map(|c| c.id.as_str()).collect();
                println!(
                    "OK {}: id={} service={} criteria={} ({})",
                    path.display(),
                    spec.id,
                    spec.service,
                    spec.criteria.len(),
                    ids.join(", ")
                );
                if allow_placeholders {
                    let ph = placeholder_paths(&val, "$");
                    if !ph.is_empty() {
                        eprintln!(
                            "warning: {} unreplaced placeholder(s): {}",
                            ph.len(),
                            ph.join(", ")
                        );
                    }
                }
                Ok(0)
            }
        },
        Commands::Start(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let title = args.title.or(args.name_flag).ok_or_else(|| {
                "missing run title: pass `seal start \"<title>\" ...`".to_string()
            })?;
            let mode = validate_mode(&args.mode)?;
            let tier = if args.strict {
                Tier::Strict
            } else {
                Tier::Quick
            };

            let mut spec = if let Some(spec_path) = &args.spec {
                let raw = fs::read_to_string(spec_path)
                    .map_err(|e| format!("failed to read spec {}: {e}", spec_path.display()))?;
                let val: Value =
                    serde_json::from_str(&raw).map_err(|e| format!("invalid spec JSON: {e}"))?;
                validate_spec_value(&val, args.allow_placeholders).map_err(|e| e.to_string())?
            } else {
                if tier == Tier::Strict {
                    return Err("strict mode requires --spec <file.json>".into());
                }
                let service = args.service.as_deref().ok_or_else(|| {
                    "quick mode requires --service <name> when --spec is omitted".to_string()
                })?;
                build_quick_spec(
                    &title,
                    service,
                    args.category.as_deref(),
                    &args.expects,
                    &args.forbids,
                    &args.allow_flags,
                )?
            };

            for code in &args.allow_flags {
                if !spec.allowed_red_flags.iter().any(|c| c == code) {
                    spec.allowed_red_flags.push(code.clone());
                }
            }

            let baseline = match &args.repo {
                Some(repo) => Some(capture_git_baseline(repo)?),
                None => None,
            };

            let labels = parse_labels(&args.labels)?;
            let metadata = parse_json_object(args.metadata.as_deref())?;
            let hot_group = args.hot_group.or_else(|| {
                metadata
                    .get("hot_group_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });

            let run = store
                .create_run(CreateRunInput {
                    title,
                    tier,
                    mode,
                    spec,
                    hot_group_id: hot_group,
                    previous_run_id: args.previous_run,
                    repo_path: baseline.as_ref().map(|b| b.repo_path.display().to_string()),
                    git_branch: baseline.as_ref().and_then(|b| b.branch.clone()),
                    git_head: baseline.as_ref().and_then(|b| b.head.clone()),
                    git_dirty: baseline.as_ref().map(|b| b.dirty).unwrap_or(false),
                    diff_bytes: baseline.as_ref().and_then(|b| b.diff_bytes.clone()),
                    untracked_bytes: baseline.as_ref().and_then(|b| b.untracked_bytes.clone()),
                    baseline_tracked_sha: baseline.as_ref().and_then(|b| b.tracked_sha.clone()),
                    baseline_untracked_sha: baseline.as_ref().and_then(|b| b.untracked_sha.clone()),
                    baseline_files: baseline.as_ref().map(baseline_inputs).unwrap_or_default(),
                    env_summary: args.env_summary,
                    labels,
                    metadata,
                })
                .map_err(|e| e.to_string())?;

            if args.id_only {
                println!("{}", run.id);
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&run).map_err(|e| e.to_string())?
                );
            }
            Ok(0)
        }
        Commands::Exec(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run.as_deref(), false)?;
            let corr = parse_json_object(args.correlation.as_deref())?;
            let outcome = run_exec(
                &store,
                &run_id,
                ExecOptions {
                    name: args.name,
                    argv: args.cmd,
                    cwd: args.cwd,
                    timeout_secs: args.timeout,
                    echo: !args.quiet,
                    correlation: corr,
                    expect_exit: args.expect_exit,
                    allow_fail: args.allow_fail,
                    interactive: args.interactive,
                },
            )
            .map_err(|e| e.to_string())?;
            if outcome.directives_rejected > 0 {
                eprintln!(
                    "seal: ignored {} untrusted @@SEAL directive(s); emit `@@SEAL:$SEAL_STEP_TOKEN {{...}}` with this step's token",
                    outcome.directives_rejected
                );
            }
            if let Some(sig) = outcome.interrupted_by {
                return Ok(128 + sig);
            }
            if outcome.status == StepStatus::Passed {
                return Ok(0);
            }
            Ok(match outcome.exit_code {
                Some(0) | None => 1,
                Some(code) => code,
            })
        }
        Commands::Flag(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run.as_deref(), false)?;
            let sev = RedFlagSeverity::from_str(&args.severity)?;
            let ev = args
                .evidence
                .as_deref()
                .map(parse_json_or_text)
                .unwrap_or_else(|| json!({}));
            let rf = store
                .add_red_flag(
                    &run_id,
                    step_identity(&store, &run_id).as_deref(),
                    &args.code,
                    sev,
                    &args.msg,
                    &ev,
                    &args.source,
                )
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rf).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        Commands::Assert(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run.as_deref(), false)?;
            let cid = args.criterion.or(args.criterion_flag).ok_or_else(|| {
                "missing criterion ID (pass positional argument or --criterion)".to_string()
            })?;
            let status = AssertionStatus::from_str(&args.status)?;
            let requested = Evaluator::from_str(&args.evaluator)?;
            let step_id = step_identity(&store, &run_id);
            let evaluator = if requested == Evaluator::Auto && step_id.is_none() {
                eprintln!(
                    "seal: evaluator 'auto' is reserved for probes running inside `seal exec` (valid SEAL_STEP_TOKEN); recording as 'agent'"
                );
                Evaluator::Agent
            } else {
                requested
            };
            let actual = parse_json_or_text(&args.actual);
            let details = args.details.as_deref().map(parse_json_or_text);
            let record = store
                .record_assertion(
                    &run_id,
                    &cid,
                    &actual,
                    status,
                    evaluator,
                    args.source.as_deref(),
                    details.as_ref(),
                    step_id.as_deref(),
                )
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        Commands::Event(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run.as_deref(), false)?;
            let ev_type = args.event_type.or(args.type_flag).ok_or_else(|| {
                "missing event type (pass positional argument or --type)".to_string()
            })?;
            let payload = args
                .payload
                .as_deref()
                .map(parse_json_or_text)
                .unwrap_or_else(|| json!({}));
            let corr = parse_json_object(args.correlation.as_deref())?;
            let ev = store
                .append_event(
                    &run_id,
                    step_identity(&store, &run_id).as_deref(),
                    &ev_type,
                    &args.source,
                    &payload,
                    &corr,
                )
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&ev).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        Commands::Artifact(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run.as_deref(), false)?;
            let corr = parse_json_object(args.correlation.as_deref())?;
            let art = store
                .add_artifact_from_file(
                    &run_id,
                    step_identity(&store, &run_id).as_deref(),
                    &args.file,
                    args.name.as_deref(),
                    &args.kind,
                    args.media_type.as_deref(),
                    &corr,
                )
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&art).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        Commands::Link(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run.as_deref(), false)?;
            let link = store
                .add_link(&run_id, &args.kind, &args.label, &args.url)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&link).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        Commands::Env(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run.as_deref(), false)?;
            store
                .update_env_summary(&run_id, &args.summary)
                .map_err(|e| e.to_string())?;
            println!("Updated env summary for {run_id}: {}", args.summary);
            Ok(0)
        }
        Commands::Finish(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run.as_deref(), false)?;
            if !args.auto && args.status.is_none() {
                return Err(
                    "pass --status passed|failed|needs_review|aborted|incomplete or --auto".into(),
                );
            }
            let requested = args
                .status
                .as_deref()
                .map(RunStatus::from_str)
                .transpose()?;
            let run = store.ensure_open(&run_id).map_err(|e| e.to_string())?;
            if args.skip_baseline_check {
                if run.baseline_tracked_sha.is_some() {
                    record_seal_flag(
                        &store,
                        &run_id,
                        "baseline_check_skipped",
                        RedFlagSeverity::Warning,
                        "baseline re-capture at finish was skipped by the caller",
                        json!({}),
                    )?;
                }
            } else {
                check_baseline_drift(&store, &run)?;
            }
            let (decision, sealed) = store
                .finish_with_gate(&run_id, requested, args.auto, args.summary.as_deref())
                .map_err(|e| e.to_string())?;

            if sealed.is_none() {
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&decision).map_err(|e| e.to_string())?
                    );
                } else {
                    eprintln!("SEAL GATE BLOCKED: {}", decision.reason.unwrap_or_default());
                }
                return Ok(2);
            }

            let final_bundle = store.load_bundle(&run_id).map_err(|e| e.to_string())?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "decision": decision,
                        "bundle": final_bundle,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_verdict_markdown(&final_bundle));
            }
            Ok(final_bundle.run.status.exit_code())
        }
        Commands::Verify(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run_id.as_deref(), true)?;
            let report = store.verify_run(&run_id).map_err(|e| e.to_string())?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else if report.ok {
                println!(
                    "OK {} sealed as '{}' · {} · {} blob(s) re-hashed",
                    report.run_id, report.status, report.computed_digest, report.blobs_checked
                );
            } else if !report.sealed {
                println!(
                    "UNSEALED {} (status '{}'): no digest recorded yet{}",
                    report.run_id,
                    report.status,
                    if report.status == RunStatus::Running {
                        "; finish the run first"
                    } else {
                        " (legacy run finished before v0.2.0)"
                    }
                );
            } else {
                println!("TAMPERED {}", report.run_id);
                if !report.digest_matches {
                    println!(
                        "  digest: stored {} != computed {}",
                        report.stored_digest.as_deref().unwrap_or("-"),
                        report.computed_digest
                    );
                }
                if !report.spec_matches {
                    println!("  spec body no longer matches spec_sha256");
                }
                for issue in &report.blob_issues {
                    println!("  {issue}");
                }
            }
            Ok(if report.ok {
                0
            } else if report.sealed {
                1
            } else {
                3
            })
        }
        Commands::Verdict(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run_id.as_deref(), true)?;
            let bundle = store.load_bundle(&run_id).map_err(|e| e.to_string())?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_verdict_markdown(&bundle));
            }
            Ok(0)
        }
        Commands::Report(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run_id.as_deref(), true)?;
            let bundle = store.load_bundle(&run_id).map_err(|e| e.to_string())?;
            if args.external {
                let mut terms = args.redact;
                if let Ok(env_terms) = std::env::var("SEAL_REDACT_TERMS") {
                    for part in env_terms.split(',') {
                        let t = part.trim();
                        if !t.is_empty() {
                            terms.push(t.to_string());
                        }
                    }
                }
                print!("{}", render_external_report(&bundle, &terms));
            } else {
                print!("{}", render_verdict_markdown(&bundle));
            }
            Ok(0)
        }
        Commands::Show(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            if let Some(sha) = &args.blob {
                let bytes = store.get_blob_bytes(sha).map_err(|e| e.to_string())?;
                print!("{}", String::from_utf8_lossy(&bytes));
                return Ok(0);
            }
            let run_id = resolve_target_run(&store, args.run_id.as_deref(), true)?;
            let bundle = store.load_bundle(&run_id).map_err(|e| e.to_string())?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }

            let show_all = !args.steps && !args.flags && !args.events && args.event_type.is_none();
            if show_all {
                print!("{}", render_verdict_markdown(&bundle));
            }
            if show_all || args.flags {
                println!("\n== Red Flags ({}) ==", bundle.red_flags.len());
                for f in &bundle.red_flags {
                    println!(
                        "  [{}{}] {} ({}) — {}",
                        f.severity,
                        if f.allowed_by_spec { ":allowed" } else { "" },
                        f.code,
                        f.source,
                        f.message
                    );
                }
            }
            if show_all || args.steps {
                println!("\n== Steps ({}) ==", bundle.steps.len());
                for s in &bundle.steps {
                    println!(
                        "  #{} {} [{}] rc={:?} {}ms out={} err={} (stdout_sha={:?})",
                        s.seq,
                        s.name,
                        s.status.as_str(),
                        s.exit_code,
                        s.duration_ms.unwrap_or(0),
                        format_bytes(s.stdout_bytes),
                        format_bytes(s.stderr_bytes),
                        s.stdout_blob_sha.as_deref().map(|x| &x[..x.len().min(12)])
                    );
                }
            }
            if args.events || args.event_type.is_some() {
                let filtered: Vec<_> = bundle
                    .events
                    .iter()
                    .filter(|e| {
                        args.event_type
                            .as_deref()
                            .map(|t| e.event_type == t)
                            .unwrap_or(true)
                    })
                    .collect();
                let start = filtered.len().saturating_sub(args.tail);
                println!(
                    "\n== Events (showing {}/{}) ==",
                    filtered.len() - start,
                    filtered.len()
                );
                for e in &filtered[start..] {
                    println!(
                        "  {} [{}] ({}) {}",
                        &e.created_at[..e.created_at.len().min(19)],
                        e.event_type,
                        e.source,
                        e.payload
                    );
                }
            }
            Ok(0)
        }
        Commands::List(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let status = args
                .status
                .as_deref()
                .map(RunStatus::from_str)
                .transpose()?;
            let mode = args.mode.as_deref().map(validate_mode).transpose()?;
            let label = match &args.label {
                Some(raw) => {
                    let (k, v) = raw
                        .split_once('=')
                        .ok_or_else(|| format!("invalid --label '{raw}' (expected key=value)"))?;
                    Some((k.trim().to_string(), v.trim().to_string()))
                }
                None => None,
            };
            let items = store
                .list_runs(&ListFilter {
                    service: args.service,
                    status,
                    mode,
                    hot_group_id: args.hot_group,
                    label,
                    pinned_only: args.pinned,
                    limit: args.limit,
                })
                .map_err(|e| e.to_string())?;

            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }

            if items.is_empty() {
                println!("(no seal runs found)");
                return Ok(0);
            }
            let total_bytes: u64 = items.iter().map(|i| i.stored_bytes).sum();
            for i in &items {
                let pin = if i.pinned { "*" } else { " " };
                let flag_str = format!("flags={}B/{}W", i.blocker_flags, i.warning_flags);
                println!(
                    "{pin} {}  [{:12}]  {:5}/{:6}  {:>8}  {:<10}  {}/{}  {}  ({})",
                    i.id,
                    i.status.as_str(),
                    i.mode,
                    i.tier.as_str(),
                    format_bytes(i.stored_bytes),
                    flag_str,
                    i.passed_assertions,
                    i.total_criteria,
                    i.title,
                    i.category_id
                );
            }
            println!(
                "\nTotal: {} runs · {} stored (deduplicated + compressed)",
                items.len(),
                format_bytes(total_bytes)
            );
            Ok(0)
        }
        Commands::Pin(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run_id.as_deref(), true)?;
            store
                .set_pinned(&run_id, !args.unpin)
                .map_err(|e| e.to_string())?;
            println!(
                "{} {run_id}",
                if args.unpin { "Unpinned" } else { "Pinned" }
            );
            Ok(0)
        }
        Commands::Export(args) => {
            let store = SealStore::open_default().map_err(|e| e.to_string())?;
            let run_id = resolve_target_run(&store, args.run_id.as_deref(), true)?;
            let bundle = store.load_bundle(&run_id).map_err(|e| e.to_string())?;
            export_single_file_html(&store, &bundle, &args.html).map_err(|e| e.to_string())?;
            println!("Exported single-file HTML report: {}", args.html.display());
            Ok(0)
        }
        Commands::Prune(args) => {
            let mut store = SealStore::open_default().map_err(|e| e.to_string())?;
            let days = parse_duration_days(&args.older_than)?;
            let summary = store
                .prune(days, !args.include_pinned, args.keep_recent, args.dry_run)
                .map_err(|e| e.to_string())?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
            } else if summary.dry_run {
                println!(
                    "[dry-run] Would delete {} runs (keeping pinned={} recent={})",
                    summary.candidate_runs, !args.include_pinned, args.keep_recent
                );
            } else {
                println!(
                    "Pruned {} runs, {} orphan blobs, freed {}",
                    summary.deleted_runs,
                    summary.deleted_blobs,
                    format_bytes(summary.freed_bytes)
                );
            }
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if let Some(result) = updater::internal_command(&raw_args) {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                eprintln!("seal: {msg}");
                ExitCode::from(1)
            }
        };
    }
    updater::on_start(&raw_args);

    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(msg) => {
            eprintln!("seal: {msg}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}
