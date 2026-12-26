use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use ringobom_core::audit::{AuditFilter, filter_findings};
use ringobom_core::config::Config;
use ringobom_core::diff::{diff_snapshots, render_diff_text};
use ringobom_core::export::cyclonedx::to_cyclonedx_json;
use ringobom_core::export::markdown::to_markdown;
use ringobom_core::export::to_json_pretty;
use ringobom_core::model::{Component, ComponentKind, InstallSource, Severity, Snapshot};
use ringobom_core::query::{ComponentFilter, filter_components};
use ringobom_core::updates::{UpdateCheckResult, check_updates};
use ringobom_core::{run_component_scan, run_scan};
use ringobom_web::serve_loopback;
use ringobom_web::state::{AppState, SnapshotOrigin};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SeverityArg {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Critical => Severity::Critical,
            SeverityArg::High => Severity::High,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::Low => Severity::Low,
            SeverityArg::Info => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    #[value(name = "cyclonedx", alias = "cdx")]
    CycloneDx,
    #[value(name = "markdown", alias = "md")]
    Markdown,
    #[value(name = "json")]
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ComponentKindArg {
    #[value(name = "app", alias = "os-app")]
    App,
    #[value(name = "cask", alias = "brew-cask")]
    Cask,
    #[value(name = "formula", alias = "brew-formula")]
    Formula,
    #[value(name = "cli", alias = "global-cli")]
    Cli,
    #[value(name = "stray", alias = "stray-binary")]
    Stray,
    #[value(name = "image", alias = "container-image")]
    Image,
}

impl From<ComponentKindArg> for ComponentKind {
    fn from(value: ComponentKindArg) -> Self {
        match value {
            ComponentKindArg::App => ComponentKind::OsApp,
            ComponentKindArg::Cask => ComponentKind::BrewCask,
            ComponentKindArg::Formula => ComponentKind::BrewFormula,
            ComponentKindArg::Cli => ComponentKind::GlobalCli,
            ComponentKindArg::Stray => ComponentKind::StrayBinary,
            ComponentKindArg::Image => ComponentKind::ContainerImage,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum InstallSourceArg {
    #[value(name = "manual")]
    Manual,
    #[value(name = "mas", alias = "mac-app-store")]
    Mas,
    #[value(name = "brew-cask")]
    BrewCask,
    #[value(name = "brew-formula")]
    BrewFormula,
    #[value(name = "uv-tool")]
    UvTool,
    #[value(name = "npm-global")]
    NpmGlobal,
    #[value(name = "cargo")]
    Cargo,
    #[value(name = "unmanaged-binary")]
    UnmanagedBinary,
    #[value(name = "docker")]
    Docker,
    #[value(name = "podman")]
    Podman,
    #[value(name = "unknown")]
    Unknown,
}

impl From<InstallSourceArg> for InstallSource {
    fn from(value: InstallSourceArg) -> Self {
        match value {
            InstallSourceArg::Manual => InstallSource::Manual,
            InstallSourceArg::Mas => InstallSource::MacAppStore,
            InstallSourceArg::BrewCask => InstallSource::BrewCask,
            InstallSourceArg::BrewFormula => InstallSource::BrewFormula,
            InstallSourceArg::UvTool => InstallSource::UvTool,
            InstallSourceArg::NpmGlobal => InstallSource::NpmGlobal,
            InstallSourceArg::Cargo => InstallSource::Cargo,
            InstallSourceArg::UnmanagedBinary => InstallSource::UnmanagedBinary,
            InstallSourceArg::Docker => InstallSource::Docker,
            InstallSourceArg::Podman => InstallSource::Podman,
            InstallSourceArg::Unknown => InstallSource::Unknown,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "ringobom",
    version,
    about = "Unified Workstation BOM & Inventory CLI for macOS developers"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan OS apps, container images, dev projects, and AI agent configs into snapshot.json and INVENTORY.md
    Scan {
        #[arg(short, long, default_value = ".")]
        output_dir: PathBuf,
        #[arg(long)]
        with_cve: bool,
    },
    /// List installed apps, packages, container images, and tools with their versions
    List {
        /// Path to snapshot.json (if omitted, runs a read-only live scan)
        snapshot: Option<PathBuf>,
        /// Filter by component kind (app, cask, formula, cli, stray, image)
        #[arg(long, value_enum)]
        kind: Option<ComponentKindArg>,
        /// Filter by install source (manual, mas, brew-cask, brew-formula, docker, podman, etc.)
        #[arg(long, value_enum)]
        source: Option<InstallSourceArg>,
        /// Case-insensitive substring filter on name, bundle ID, or path
        #[arg(short = 'f', long)]
        filter: Option<String>,
        /// Check latest available versions online (opt-in; Sparkle, MAS, Homebrew, Cask API)
        #[arg(long)]
        check_updates: bool,
        /// Output matching components as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show deterministic diff between two snapshots
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Audit a snapshot for risks (inline secrets, unpinned MCPs, container tags, CVEs)
    Audit {
        snapshot: Option<PathBuf>,
        /// Minimum severity to display (defaults to --fail-on value if set, otherwise medium)
        #[arg(long, value_enum)]
        min_severity: Option<SeverityArg>,
        /// Filter findings by category (e.g., vulnerability, ai_agent, os_app, container)
        #[arg(long)]
        category: Option<String>,
        /// Exit with code 1 if any finding meets or exceeds this severity
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
    },
    /// Export a snapshot to CycloneDX, Markdown, or JSON
    Export {
        snapshot: PathBuf,
        #[arg(long, value_enum, default_value_t = ExportFormat::CycloneDx)]
        format: ExportFormat,
    },
    /// Launch the local loopback-only Web UI (127.0.0.1)
    Serve {
        /// Optional path to a snapshot.json file (if omitted, runs an in-memory offline live scan)
        snapshot: Option<PathBuf>,
        /// Loopback TCP port to listen on (0 assigns an ephemeral port)
        #[arg(long, default_value_t = 7878)]
        port: u16,
        /// Open the local Web UI URL in the default browser after binding
        #[arg(long)]
        open: bool,
        /// Disable live workstation scanning from the Web UI (start empty if no snapshot is provided)
        #[arg(long)]
        no_live_scan: bool,
    },
    /// Generate shell completion script (bash, zsh, fish, elvish, powershell)
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
}

fn load_snapshot(path: &PathBuf) -> Result<Snapshot> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read snapshot: {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse snapshot JSON: {}", path.display()))
}

fn sanitize_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\r' | '\n' | '\t' => out.push(' '),
            ch if ch.is_control() => {}
            ch => out.push(ch),
        }
    }
    out
}

fn pad_right(s: &str, width: usize) -> String {
    let pad = width.saturating_sub(s.chars().count());
    if pad == 0 {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(pad))
    }
}

fn render_aligned_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    debug_assert!(!headers.is_empty());
    let col_count = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();

    for row in rows {
        for (i, cell) in row.iter().enumerate().take(col_count.saturating_sub(1)) {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let format_row = |cells: &[&str]| -> String {
        let mut out = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            if i + 1 < col_count {
                out.push_str(&pad_right(cell, widths[i]));
            } else {
                out.push_str(cell);
            }
        }
        out
    };

    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(format_row(headers));
    for row in rows {
        let refs: Vec<&str> = row.iter().map(String::as_str).collect();
        lines.push(format_row(&refs));
    }
    lines.join("\n")
}

fn render_components_table(components: &[&Component]) -> String {
    let rows: Vec<Vec<String>> = components
        .iter()
        .map(|c| {
            vec![
                sanitize_cell(&c.name),
                sanitize_cell(c.version.as_deref().unwrap_or("-")),
                format!("{:?}", c.source),
                sanitize_cell(c.source_path.as_deref().unwrap_or("-")),
            ]
        })
        .collect();
    render_aligned_table(&["NAME", "VERSION", "SOURCE", "PATH"], &rows)
}

fn render_updates_table(results: &[UpdateCheckResult]) -> String {
    let rows: Vec<Vec<String>> = results
        .iter()
        .map(|r| {
            vec![
                sanitize_cell(&r.component.name),
                sanitize_cell(r.component.version.as_deref().unwrap_or("-")),
                sanitize_cell(r.latest_version.as_deref().unwrap_or("-")),
                r.status.as_display_str().to_string(),
                format!("{:?}", r.component.source),
                sanitize_cell(r.component.source_path.as_deref().unwrap_or("-")),
            ]
        })
        .collect();
    render_aligned_table(
        &["NAME", "VERSION", "LATEST", "STATUS", "SOURCE", "PATH"],
        &rows,
    )
}

fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let cmd = ("open", vec![url]);
    #[cfg(target_os = "linux")]
    let cmd = ("xdg-open", vec![url]);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let cmd = ("", Vec::<&str>::new());

    if cmd.0.is_empty() {
        eprintln!("warning: --open is not supported on this OS; open {url} manually");
        return;
    }

    if let Err(err) = std::process::Command::new(cmd.0).args(cmd.1).spawn() {
        eprintln!("warning: failed to open browser ({err}); open {url} manually");
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Scan {
            output_dir,
            with_cve,
        } => {
            let mut config = Config::load_or_default()?;
            if with_cve {
                config.with_cve = true;
            }
            let snapshot = run_scan(&config)?;

            fs::create_dir_all(&output_dir)?;
            let json_path = output_dir.join("snapshot.json");
            let md_path = output_dir.join("INVENTORY.md");

            fs::write(&json_path, to_json_pretty(&snapshot)?)?;
            fs::write(&md_path, to_markdown(&snapshot))?;

            for warning in &snapshot.warnings {
                eprintln!("warning: {warning}");
            }

            println!(
                "Scanned {} components, {} projects, {} MCP servers, {} findings.",
                snapshot.components.len(),
                snapshot.projects.len(),
                snapshot.mcp_servers.len(),
                snapshot.findings.len()
            );
            println!("Wrote {} and {}", json_path.display(), md_path.display());
            Ok(ExitCode::SUCCESS)
        }
        Commands::List {
            snapshot,
            kind,
            source,
            filter,
            check_updates: should_check_updates,
            json,
        } => {
            let snap = match snapshot {
                Some(path) => load_snapshot(&path)?,
                None => {
                    let config = Config::load_or_default()?;
                    let live = run_component_scan(&config)?;
                    for warning in &live.warnings {
                        eprintln!("warning: {warning}");
                    }
                    live
                }
            };

            let matched = filter_components(
                &snap.components,
                &ComponentFilter {
                    kind: kind.map(Into::into),
                    source: source.map(Into::into),
                    query: filter,
                },
            );

            if should_check_updates {
                if matched.is_empty() {
                    if json {
                        println!("[]");
                    } else {
                        println!("No matching components.");
                    }
                } else {
                    let report = check_updates(&matched);
                    for warning in &report.warnings {
                        eprintln!("warning: {warning}");
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report.results)?);
                    } else {
                        println!("{}", render_updates_table(&report.results));
                    }
                }
            } else if json {
                println!("{}", serde_json::to_string_pretty(&matched)?);
            } else if matched.is_empty() {
                println!("No matching components.");
            } else {
                println!("{}", render_components_table(&matched));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff { old, new, json } => {
            let old_snap = load_snapshot(&old)?;
            let new_snap = load_snapshot(&new)?;
            let report = diff_snapshots(&old_snap, &new_snap);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", render_diff_text(&report));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Audit {
            snapshot,
            min_severity,
            category,
            fail_on,
        } => {
            let snap = match snapshot {
                Some(path) => load_snapshot(&path)?,
                None => {
                    let config = Config::load_or_default()?;
                    run_scan(&config)?
                }
            };

            let display_min: Severity = min_severity
                .or(fail_on)
                .map(Into::into)
                .unwrap_or(Severity::Medium);

            let audit_res = filter_findings(
                &snap,
                &AuditFilter {
                    severity: None,
                    min_severity: Some(display_min),
                    category,
                    rule_id: None,
                },
            );

            println!(
                "Audit summary: {} critical, {} high, {} medium, {} low, {} info",
                audit_res.summary.critical,
                audit_res.summary.high,
                audit_res.summary.medium,
                audit_res.summary.low,
                audit_res.summary.info,
            );

            if audit_res.findings.is_empty() {
                if audit_res.hidden_count > 0 {
                    println!(
                        "No findings at or above {:?} ({} lower-severity findings hidden; pass --min-severity info to show all).",
                        display_min, audit_res.hidden_count
                    );
                } else {
                    println!("No audit findings.");
                }
            } else {
                for m in &audit_res.findings {
                    let f = m.finding;
                    println!(
                        "[{:?}] {} ({}) — {}",
                        f.severity, f.rule_id, f.target, f.message
                    );
                }
                if audit_res.hidden_count > 0 {
                    println!(
                        "({} lower-severity findings hidden; pass --min-severity info to show all.)",
                        audit_res.hidden_count
                    );
                }
            }

            if let Some(threshold_arg) = fail_on {
                let threshold: Severity = threshold_arg.into();
                if audit_res.summary.has_at_or_above(threshold) {
                    return Ok(ExitCode::from(1));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Export { snapshot, format } => {
            let snap = load_snapshot(&snapshot)?;
            let rendered = match format {
                ExportFormat::CycloneDx => to_cyclonedx_json(&snap)?,
                ExportFormat::Markdown => to_markdown(&snap),
                ExportFormat::Json => to_json_pretty(&snap)?,
            };
            println!("{rendered}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve {
            snapshot,
            port,
            open,
            no_live_scan,
        } => {
            let config = Config::load_or_default()?;
            let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
            let mut app_state = AppState::new(config.clone(), home_dir, !no_live_scan)?;

            if let Some(path) = snapshot {
                let snap = load_snapshot(&path)?;
                let label = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("snapshot.json")
                    .to_string();
                app_state = app_state.with_initial_snapshot(label, SnapshotOrigin::File, snap);
            } else if !no_live_scan {
                let mut offline_cfg = config;
                offline_cfg.with_cve = false;
                let live = run_scan(&offline_cfg)?;
                for warning in &live.warnings {
                    eprintln!("warning: {warning}");
                }
                let label = format!("Live Scan ({})", live.generated_at.format("%H:%M:%S UTC"));
                app_state = app_state.with_initial_snapshot(label, SnapshotOrigin::LiveScan, live);
            }

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("failed to initialize async runtime for ringobom serve")?;

            rt.block_on(serve_loopback(app_state, port, move |addr| {
                let url = format!("http://{addr}/");
                println!("{url}");
                if open {
                    open_url_in_browser(&url);
                }
            }))?;

            Ok(ExitCode::SUCCESS)
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "ringobom", &mut std::io::stdout());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn render_table_sanitizes_newlines_aligns_unicode_and_trims_trailing_spaces() {
        let a = Component {
            name: "Café\n\x1bApp".into(),
            kind: ComponentKind::OsApp,
            source: InstallSource::Manual,
            version: Some("1.0.0".into()),
            bundle_id: None,
            source_path: Some("/Applications/Cafe.app".into()),
            has_auto_updater: Some(false),
            metadata: BTreeMap::new(),
        };
        let b = Component {
            name: "stray-bin".into(),
            kind: ComponentKind::StrayBinary,
            source: InstallSource::UnmanagedBinary,
            version: None,
            bundle_id: None,
            source_path: None,
            has_auto_updater: None,
            metadata: BTreeMap::new(),
        };

        let table = render_components_table(&[&a, &b]);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("NAME"));
        assert!(lines[1].contains("Café App"));
        assert!(lines[1].contains("1.0.0"));
        assert!(lines[2].contains("stray-bin"));
        assert!(lines[2].ends_with("  -"));

        // Verify column alignment by character index (not UTF-8 bytes)
        let ver_col_0 = lines[0].chars().position(|c| c == 'V').unwrap();
        let ver_col_1 = lines[1].chars().position(|c| c == '1').unwrap();
        assert_eq!(ver_col_0, ver_col_1);

        // No trailing whitespace on any line
        for line in &lines {
            assert_eq!(*line, line.trim_end());
        }
    }

    #[test]
    fn render_updates_table_includes_latest_and_status_without_trailing_spaces() {
        use ringobom_core::updates::UpdateStatus;

        let results = vec![
            UpdateCheckResult {
                component: Component {
                    name: "lghub".into(),
                    kind: ComponentKind::OsApp,
                    source: InstallSource::Manual,
                    version: Some("2026.8.1050085".into()),
                    bundle_id: Some("com.logi.ghub".into()),
                    source_path: Some("/Applications/lghub.app".into()),
                    has_auto_updater: Some(false),
                    metadata: BTreeMap::new(),
                },
                latest_version: Some("2026.8.1032159".into()),
                status: UpdateStatus::Ahead,
                source_checked: Some("brew_cask_api".into()),
                matched_id: Some("logitech-g-hub".into()),
                note: None,
            },
            UpdateCheckResult {
                component: Component {
                    name: "UnknownApp".into(),
                    kind: ComponentKind::OsApp,
                    source: InstallSource::Manual,
                    version: Some("1.0.0".into()),
                    bundle_id: None,
                    source_path: None,
                    has_auto_updater: Some(false),
                    metadata: BTreeMap::new(),
                },
                latest_version: None,
                status: UpdateStatus::Unknown,
                source_checked: None,
                matched_id: None,
                note: None,
            },
        ];

        let table = render_updates_table(&results);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("LATEST"));
        assert!(lines[0].contains("STATUS"));
        assert!(lines[1].contains("2026.8.1032159"));
        assert!(lines[1].contains("ahead"));
        assert!(lines[2].contains("unknown"));
        assert!(lines[2].ends_with("  -"));
        for line in &lines {
            assert_eq!(*line, line.trim_end());
        }
    }
}
