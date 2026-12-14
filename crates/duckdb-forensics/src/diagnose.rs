use crate::oracle::{OracleLimits, Trial, run_copy};
use crate::recover::{RecoverError, assess_pairing, wal_path};
use crate::verify_path;
use crate::wal::{WalOptions, inspect_wal_with_options};
use duckdb_report::diagnostic::{Diagnostic, Segment};
use std::path::Path;

pub fn diagnose(path: &Path, engine: Option<&Path>) -> Result<Diagnostic, RecoverError> {
    diagnose_with_catalog(path, engine, false)
}

pub fn diagnose_with_catalog(
    path: &Path,
    engine: Option<&Path>,
    include_catalog: bool,
) -> Result<Diagnostic, RecoverError> {
    diagnose_inner(path, engine, include_catalog, false, None)
}

pub fn diagnose_native(path: &Path) -> Result<Diagnostic, RecoverError> {
    diagnose_inner(path, None, true, true, None)
}

pub(crate) fn diagnose_layouts(
    path: &Path,
    layouts: &mut crate::native::Layouts,
) -> Result<Diagnostic, RecoverError> {
    diagnose_inner(path, None, true, true, Some(layouts))
}

fn diagnose_inner(
    path: &Path,
    engine: Option<&Path>,
    include_catalog: bool,
    native: bool,
    layouts: Option<&mut crate::native::Layouts>,
) -> Result<Diagnostic, RecoverError> {
    let mut database = verify_path(path, true)?;
    let mut native_map = crate::native::NativeMap {
        layouts: layouts.as_ref().map(|_| Default::default()),
        ..Default::default()
    };
    let catalog = if include_catalog {
        let result =
            crate::catalog::read_catalog(path, &database, native.then_some(&mut native_map))
                .map_err(|source| RecoverError::Inventory {
                    path: path.to_owned(),
                    source,
                })?;
        database
            .coverage
            .not_checked
            .retain(|item| item != "catalog and table metadata deserialization");
        database
            .coverage
            .not_checked
            .push("Full catalog semantics and table storage metadata".into());
        if !result.objects.is_empty() {
            database.coverage.checked.push(format!(
                "{} checkpoint catalog object envelopes",
                result.objects.len()
            ));
        }
        if result.status != "decoded" {
            database.coverage.unavailable.push(format!(
                "Remaining checkpoint catalog objects ({})",
                result.status
            ));
        }
        Some(result)
    } else {
        None
    };
    let companion = wal_path(path);
    let wal = match companion.symlink_metadata() {
        Ok(meta) if meta.is_file() => Some(inspect_wal_with_options(
            &companion,
            Default::default(),
            WalOptions {
                timeline: true,
                ..Default::default()
            },
        )?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        result => {
            return Err(RecoverError::Inventory {
                path: companion,
                source: result
                    .err()
                    .unwrap_or_else(|| std::io::Error::other("expected a regular companion WAL")),
            });
        }
    };
    let mut findings = database.findings.clone();
    let mut unknowns = Vec::new();
    let pairing = wal.as_ref().map(|w| {
        findings.extend_from_slice(&w.findings);
        assess_pairing(&database, w, &mut findings, &mut unknowns)
    });
    let mut segments = vec![];
    let mut mapping = "not_requested";
    if native {
        mapping = match catalog.as_ref().map(|c| c.status.as_str()) {
            Some("unavailable" | "absent") | None => "unavailable",
            Some("decoded") if native_map.unknowns.is_empty() => "native_checkpoint",
            _ => "native_partial",
        };
        if mapping == "native_checkpoint" || mapping == "native_partial" {
            database.coverage.checked.push(format!(
                "{} mapped physical checkpoint segments",
                native_map.segments.len()
            ));
            database
                .coverage
                .not_checked
                .retain(|s| s != "row groups, compression, and business data semantics");
            database
                .coverage
                .not_checked
                .push("Row values, decompression and logical consistency".into());
            if mapping == "native_partial" {
                database
                    .coverage
                    .unavailable
                    .push("Incomplete native checkpoint segment mapping".into());
            }
        }
        if let (Some(dst), Some(src)) = (layouts, native_map.layouts) {
            *dst = src;
        }
        segments = native_map.segments;
        unknowns.extend(native_map.unknowns);
    }
    if let Some(exe) = engine {
        mapping = "unavailable";
        if database.input.file_size <= 16 * 1024 * 1024 * 1024 && database.input.sha256.is_some() {
            // Map only checkpointed segments, independent of WAL replay.
            let report = run_copy(
                exe,
                path,
                None,
                &database,
                OracleLimits::default(),
                Some(Trial {
                    workspace: &std::env::temp_dir(),
                    truncate: None,
                    wal_hash: None,
                    map_blocks: true,
                }),
            )?;
            #[derive(serde::Deserialize)]
            struct Batch {
                segments: Vec<Segment>,
            }
            if let Some(run) = report.runs.get(2)
                && run.exit_code == Some(0)
                && run.error.is_none()
                && !run.timed_out
            {
                if run.stdout_truncated {
                    mapping = "output_limit";
                } else if let Ok([batch]) = serde_json::from_str::<[Batch; 1]>(&run.stdout) {
                    segments = batch.segments;
                    mapping = if segments.len() > 256 {
                        "segment_limit"
                    } else {
                        "checkpoint_only"
                    };
                    segments.truncate(256);
                }
            }
        } else {
            mapping = "copy_limit";
        }
    }
    // The verifier retains only the first missing block as an example.
    // Every mapped reference beyond the complete physical range is affected.
    let missing_from = database.selected_header.as_ref().map(|header| {
        database
            .input
            .file_size
            .saturating_sub(duckdb_format::BLOCK_START)
            / header.block_alloc_size
    });
    for segment in &mut segments {
        segment.issue_observed = missing_from.is_some_and(|first| {
            segment.block_id >= first || segment.additional_block_ids.iter().any(|id| *id >= first)
        }) || database
            .blocks
            .issues
            .iter()
            .filter_map(|issue| issue.block_id)
            .any(|id| id == segment.block_id || segment.additional_block_ids.contains(&id));
    }
    Ok(Diagnostic {
        catalog,
        schema_version: "1".into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        database,
        wal,
        wal_pairing: pairing,
        findings,
        unknowns,
        mapping: mapping.into(),
        segments,
    })
}
