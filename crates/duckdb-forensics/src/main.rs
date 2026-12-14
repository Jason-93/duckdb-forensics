#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::{Display, Formatter};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use duckdb_forensics::inspect::{InspectError, inspect_path};
use duckdb_forensics::output::{OutputError, write_report};
use duckdb_forensics::recover::RecoveryLimits;
use duckdb_forensics::recover::{RecoverError, recover_plan_with_options};
use duckdb_forensics::verify::{VerifyError, verify_path_with_oracle};
use duckdb_forensics::wal::{WalInspectError, WalOptions, inspect_wal_with_options};
use duckdb_report::recovery::render_recovery_plan_text;
use duckdb_report::render_text;
use duckdb_report::verify::render_verify_text;
use duckdb_report::wal::render_wal_text;

#[derive(Debug, Parser)]
#[command(
    name = "duckdb-forensics",
    version,
    about = "Offline DuckDB crash-site inspector"
)]
struct Cli {
    #[arg(
        long,
        global = true,
        value_enum,
        help = "Return exit code 1 after writing a report with corruption findings"
    )]
    fail_on: Option<FailOn>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Plan checkpoint salvage or export from a copy as Parquet or native CSV and JSONL
    #[command(group=clap::ArgGroup::new("salvage_backend").args(["duckdb","native"]))]
    Salvage {
        db_path: PathBuf,
        #[command(flatten)]
        options: Box<duckdb_forensics::salvage::Options>,
        /// Trusted DuckDB v2.0.0 executable for opt-in export
        #[arg(long, requires = "output_dir")]
        duckdb: Option<PathBuf>,
        /// Retry failed checkpoint reads with Rust in auto mode
        #[arg(long, value_enum, requires = "duckdb", conflicts_with = "native")]
        strategy: Option<Strategy>,
        /// Include a matched, fully flushed WAL using DuckDB on isolated copies
        #[arg(long, requires = "duckdb", conflicts_with = "native")]
        include_wal: bool,
        /// Decode supported scalar columns in Rust without DuckDB
        #[arg(long, requires = "output_dir", conflicts_with = "duckdb")]
        native: bool,
        /// New private directory for the manifest and recovered data
        #[arg(long, requires = "salvage_backend")]
        output_dir: Option<PathBuf>,
        #[arg(long,value_enum,default_value_t=OutputFormat::Text)]
        format: OutputFormat,
    },
    #[command(
        about = "Scan all blocks and the exact companion WAL, with optional checkpoint mapping"
    )]
    Diagnose {
        db_path: PathBuf,
        #[arg(long,value_enum,default_value_t=DiagnosticFormat::Text)]
        format: DiagnosticFormat,
        #[arg(long, help = "Create a new report file (never overwrite)")]
        output: Option<PathBuf>,
        #[arg(
            long,
            value_name = "DUCKDB",
            help = "Use a trusted DuckDB v2 CLI on a main-file copy and disclose schema, table and column names"
        )]
        map_blocks: Option<PathBuf>,
        #[arg(
            long,
            help = "Read simple checkpoint schemas and tables offline, including object names"
        )]
        catalog: bool,
        #[arg(
            long,
            conflicts_with = "map_blocks",
            help = "Map supported checkpoint columns to blocks offline. Includes --catalog and exposes object names"
        )]
        native_blocks: bool,
    },
    #[command(about = "Inspect DuckDB v2.0.0 main-file headers and basic block geometry")]
    Inspect {
        #[arg(value_name = "DB_PATH")]
        db_path: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        #[arg(long, help = "Hide the normalized input path in the report")]
        hide_path: bool,
    },
    #[command(about = "Verify DuckDB v2.0.0 headers, blocks, and metadata chains read-only")]
    Verify {
        #[arg(value_name = "DB_PATH")]
        db_path: PathBuf,
        #[arg(long, help = "Stream and checksum every complete physical block")]
        blocks: bool,
        #[arg(
            long,
            value_name = "PATH",
            help = "Explicit official DuckDB v2.0.0 executable for copy-only Oracle checks"
        )]
        duckdb: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    #[command(about = "Generate an advisory recovery plan without modifying evidence")]
    RecoverPlan {
        #[arg(value_name = "EVIDENCE_DIR")]
        evidence_dir: PathBuf,
        #[arg(
            long,
            value_name = "PATH",
            help = "Explicit official DuckDB v2.0.0 executable for copy-only Oracle checks"
        )]
        duckdb: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    #[command(about = "Compare read-only opens and table scans on disposable copies")]
    RecoverTest {
        evidence_dir: PathBuf,
        #[arg(long)]
        duckdb: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long,default_value_t=16*1024*1024*1024u64)]
        max_copy_bytes: u64,
        #[arg(long,value_enum,default_value_t=OutputFormat::Text)]
        format: OutputFormat,
    },
    #[command(about = "Inspect unencrypted DuckDB WAL v2 frames without replay")]
    Wal {
        #[arg(value_name = "WAL_PATH")]
        wal_path: PathBuf,
        #[arg(
            long,
            help = "Group retained entries by Flush and show declared chunk dimensions"
        )]
        timeline: bool,
        /// Reveal supported row values and names from trusted Flush groups
        #[arg(long)]
        changes: bool,
        #[arg(
            long,
            requires = "timeline",
            help = "Include schema and table names from verified USE_TABLE frames"
        )]
        show_names: bool,
        #[arg(
            long,
            help = "Search for untrusted frame candidates after a discontinuity"
        )]
        resync: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Strategy {
    Engine,
    Auto,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DiagnosticFormat {
    Text,
    Json,
    Html,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    Corruption,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug)]
enum AppError {
    Salvage(io::Error),
    Inspect(InspectError),
    WalInspect(WalInspectError),
    Verify(VerifyError),
    Recover(RecoverError),
    Serialize(serde_json::Error),
    Output(OutputError),
    Stdout(io::Error),
}

impl Display for AppError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Salvage(error) => write!(formatter, "salvage failed: {error}"),
            Self::Inspect(error) => Display::fmt(error, formatter),
            Self::WalInspect(error) => Display::fmt(error, formatter),
            Self::Verify(error) => Display::fmt(error, formatter),
            Self::Recover(error) => Display::fmt(error, formatter),
            Self::Serialize(error) => write!(formatter, "cannot serialize JSON report: {error}"),
            Self::Output(error) => Display::fmt(error, formatter),
            Self::Stdout(error) => write!(formatter, "cannot write report to stdout: {error}"),
        }
    }
}

impl Error for AppError {}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("duckdb-forensics: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, AppError> {
    let exit_code = |findings: &[duckdb_report::Finding]| {
        if matches!(cli.fail_on, Some(FailOn::Corruption))
            && findings
                .iter()
                .any(|f| f.category == duckdb_report::FindingCategory::Corruption)
        {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    };
    match cli.command {
        Command::Salvage {
            db_path,
            duckdb,
            native: _,
            options,
            strategy,
            include_wal,
            output_dir,
            format,
        } => {
            let report = duckdb_forensics::salvage::run(
                &db_path,
                output_dir.as_deref().map(|dir| (duckdb.as_deref(), dir)),
                include_wal,
                matches!(strategy, Some(Strategy::Auto)),
                &options,
            )
            .map_err(AppError::Salvage)?;
            let rendered = match format {
                OutputFormat::Text => report.text(),
                OutputFormat::Json => {
                    serde_json::to_string_pretty(&report).map_err(AppError::Serialize)? + "\n"
                }
            };
            io::stdout()
                .write_all(rendered.as_bytes())
                .map_err(AppError::Stdout)?;
            Ok(if report.status == "partial" {
                ExitCode::FAILURE
            } else {
                exit_code(&report.findings)
            })
        }
        Command::Diagnose {
            db_path,
            format,
            output,
            map_blocks,
            catalog,
            native_blocks,
        } => {
            let report = if native_blocks {
                duckdb_forensics::diagnose::diagnose_native(&db_path)
            } else {
                duckdb_forensics::diagnose::diagnose_with_catalog(
                    &db_path,
                    map_blocks.as_deref(),
                    catalog,
                )
            }
            .map_err(AppError::Recover)?;
            let rendered = match format {
                DiagnosticFormat::Text => report.text(),
                DiagnosticFormat::Json => {
                    serde_json::to_string_pretty(&report).map_err(AppError::Serialize)? + "\n"
                }
                DiagnosticFormat::Html => report.html(),
            };
            if let Some(path) = output {
                if path.extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("wal") || ext.eq_ignore_ascii_case("duckdb")
                }) {
                    return Err(AppError::Output(OutputError::InvalidPath(path)));
                }
                let mut file = std::fs::File::create_new(&path).map_err(|source| {
                    AppError::Output(OutputError::Open {
                        path: path.clone(),
                        source,
                    })
                })?;
                file.write_all(rendered.as_bytes())
                    .map_err(|source| AppError::Output(OutputError::Write { path, source }))?;
            } else {
                io::stdout()
                    .write_all(rendered.as_bytes())
                    .map_err(AppError::Stdout)?;
            }
            Ok(exit_code(&report.findings))
        }
        Command::Inspect {
            db_path,
            format,
            output,
            hide_path,
        } => {
            let report = inspect_path(&db_path, hide_path).map_err(AppError::Inspect)?;
            let rendered = match format {
                OutputFormat::Text => render_text(&report),
                OutputFormat::Json => {
                    let mut json =
                        serde_json::to_string_pretty(&report).map_err(AppError::Serialize)?;
                    json.push('\n');
                    json
                }
            };
            if let Some(output) = output {
                write_report(&output, &db_path, &rendered).map_err(AppError::Output)
            } else {
                io::stdout()
                    .write_all(rendered.as_bytes())
                    .map_err(AppError::Stdout)
            }?;
            Ok(exit_code(&report.findings))
        }
        Command::Verify {
            db_path,
            blocks,
            duckdb,
            format,
        } => {
            let report = verify_path_with_oracle(&db_path, blocks, duckdb.as_deref())
                .map_err(AppError::Verify)?;
            let rendered = match format {
                OutputFormat::Text => render_verify_text(&report),
                OutputFormat::Json => {
                    let mut json =
                        serde_json::to_string_pretty(&report).map_err(AppError::Serialize)?;
                    json.push('\n');
                    json
                }
            };
            io::stdout()
                .write_all(rendered.as_bytes())
                .map_err(AppError::Stdout)?;
            Ok(exit_code(&report.findings))
        }
        Command::RecoverPlan {
            evidence_dir,
            duckdb,
            format,
        } => {
            let report = recover_plan_with_options(
                &evidence_dir,
                duckdb.as_deref(),
                RecoveryLimits::default(),
            )
            .map_err(AppError::Recover)?;
            let rendered = match format {
                OutputFormat::Text => render_recovery_plan_text(&report),
                OutputFormat::Json => {
                    let mut json =
                        serde_json::to_string_pretty(&report).map_err(AppError::Serialize)?;
                    json.push('\n');
                    json
                }
            };
            io::stdout()
                .write_all(rendered.as_bytes())
                .map_err(AppError::Stdout)?;
            Ok(exit_code(&report.findings))
        }
        Command::RecoverTest {
            evidence_dir,
            duckdb,
            workspace,
            max_copy_bytes,
            format,
        } => {
            let report = duckdb_forensics::recover::recover_test(
                &evidence_dir,
                &duckdb,
                &workspace,
                max_copy_bytes,
            )
            .map_err(AppError::Recover)?;
            let rendered = match format {
                OutputFormat::Json => {
                    serde_json::to_string_pretty(&report).map_err(AppError::Serialize)? + "\n"
                }
                OutputFormat::Text => duckdb_report::recovery::render_experiment(&report),
            };
            io::stdout()
                .write_all(rendered.as_bytes())
                .map_err(AppError::Stdout)?;
            Ok(exit_code(&report.findings))
        }
        Command::Wal {
            wal_path,
            changes,
            timeline,
            show_names,
            resync,
            format,
            output,
        } => {
            let mut report = inspect_wal_with_options(
                &wal_path,
                Default::default(),
                WalOptions {
                    timeline: timeline || changes,
                    show_names: show_names || changes,
                    resync,
                },
            )
            .map_err(AppError::WalInspect)?;
            if changes {
                duckdb_forensics::wal::decode_changes(&wal_path, &mut report)
                    .map_err(AppError::WalInspect)?;
            }
            let rendered = match format {
                OutputFormat::Text => render_wal_text(&report),
                OutputFormat::Json => {
                    let mut json =
                        serde_json::to_string_pretty(&report).map_err(AppError::Serialize)?;
                    json.push('\n');
                    json
                }
            };
            if let Some(output) = output {
                write_report(&output, &wal_path, &rendered).map_err(AppError::Output)
            } else {
                io::stdout()
                    .write_all(rendered.as_bytes())
                    .map_err(AppError::Stdout)
            }?;
            Ok(exit_code(&report.findings))
        }
    }
}
