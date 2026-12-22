use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use ringobom_core::config::Config;
use ringobom_core::diff::{diff_snapshots, render_diff_text};
use ringobom_core::export::cyclonedx::to_cyclonedx_json;
use ringobom_core::export::markdown::to_markdown;
use ringobom_core::export::to_json_pretty;
use ringobom_core::model::{Severity, Snapshot};
use ringobom_core::run_scan;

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
    /// Scan OS apps, dev projects, and AI agent configs into snapshot.json and INVENTORY.md
    Scan {
        #[arg(short, long, default_value = ".")]
        output_dir: PathBuf,
        #[arg(long)]
        with_cve: bool,
    },
    /// Show deterministic diff between two snapshots
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Audit a snapshot for risks (inline secrets, unpinned MCPs, CVEs)
    Audit {
        snapshot: Option<PathBuf>,
        /// Minimum severity to display (defaults to --fail-on value if set, otherwise medium)
        #[arg(long, value_enum)]
        min_severity: Option<SeverityArg>,
        /// Filter findings by category (e.g., vulnerability, ai_agent, os_app)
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

            let category_filter = category.as_deref().map(str::to_ascii_lowercase);
            let scoped_findings: Vec<_> = snap
                .findings
                .iter()
                .filter(|f| {
                    category_filter
                        .as_deref()
                        .is_none_or(|cat| f.category.eq_ignore_ascii_case(cat))
                })
                .collect();

            let count_sev =
                |s: Severity| scoped_findings.iter().filter(|f| f.severity == s).count();
            println!(
                "Audit summary: {} critical, {} high, {} medium, {} low, {} info",
                count_sev(Severity::Critical),
                count_sev(Severity::High),
                count_sev(Severity::Medium),
                count_sev(Severity::Low),
                count_sev(Severity::Info),
            );

            let display_min: Severity = min_severity
                .or(fail_on)
                .map(Into::into)
                .unwrap_or(Severity::Medium);

            let visible: Vec<_> = scoped_findings
                .iter()
                .copied()
                .filter(|f| f.severity.meets_threshold(display_min))
                .collect();

            if visible.is_empty() {
                let hidden = scoped_findings.len();
                if hidden > 0 {
                    println!(
                        "No findings at or above {:?} ({hidden} lower-severity findings hidden; pass --min-severity info to show all).",
                        display_min
                    );
                } else {
                    println!("No audit findings.");
                }
            } else {
                for f in &visible {
                    println!(
                        "[{:?}] {} ({}) — {}",
                        f.severity, f.rule_id, f.target, f.message
                    );
                }
                let hidden = scoped_findings.len().saturating_sub(visible.len());
                if hidden > 0 {
                    println!(
                        "({hidden} lower-severity findings hidden; pass --min-severity info to show all.)"
                    );
                }
            }

            if let Some(threshold_arg) = fail_on {
                let threshold: Severity = threshold_arg.into();
                if scoped_findings
                    .iter()
                    .any(|f| f.severity.meets_threshold(threshold))
                {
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
