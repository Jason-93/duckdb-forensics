//! Checkpoint salvage with opt-in WAL materialization. Native metadata establishes candidates, never readability.
use crate::diagnose::{diagnose_layouts, diagnose_native};
mod cache;
mod csv;
mod inventory;
mod rebuild;
mod selection;
use crate::oracle::{INIT_SQL, OracleLimits, execute, stream_sha256};
use crate::recover::wal_path;
use duckdb_report::diagnostic::{CatalogObject, Diagnostic};
use duckdb_report::salvage::{Projection, RowRange, SalvageReport, State, Table};
pub use selection::Options;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

const MAX_PROJECTIONS: usize = 256;
const MAX_COPY: u64 = 16 * 1024 * 1024 * 1024;
const ROW_ID: &str = "__salvage_rowid";

fn invalid_identifier(table: &Table) -> Option<&'static str> {
    let mut names = BTreeSet::new();
    if table
        .columns
        .iter()
        .any(|c| !names.insert(c.to_ascii_lowercase()))
    {
        Some("ambiguous_identifier")
    } else if table
        .columns
        .iter()
        .any(|c| c.eq_ignore_ascii_case("rowid") || c.eq_ignore_ascii_case(ROW_ID))
    {
        Some("rowid_name_conflict")
    } else if table
        .columns
        .iter()
        .chain([&table.name, &table.schema])
        .any(|s| s.is_empty() || s.chars().any(char::is_control))
    {
        Some("unsupported_identifier")
    } else if table.columns.iter().map(|s| s.len() + 3).sum::<usize>() > 16000 {
        Some("projection_too_wide")
    } else {
        None
    }
}

fn plan(d: Diagnostic) -> SalvageReport {
    let mut tables = vec![];
    let mut catalog_status = "unavailable".to_string();
    if let Some(catalog) = d.catalog {
        catalog_status = catalog.status;
        let mut seen = BTreeSet::new();
        let mut duplicates = BTreeSet::new();
        for object in &catalog.objects {
            if let CatalogObject::Table { schema, name, .. } = object {
                let key = (schema.to_ascii_lowercase(), name.to_ascii_lowercase());
                if !seen.insert(key.clone()) {
                    duplicates.insert(key);
                }
            }
        }
        for object in catalog.objects {
            let CatalogObject::Table {
                schema,
                name,
                columns,
                declared_rows,
                row_group_counts,
                ..
            } = object
            else {
                continue;
            };
            let mut table = Table {
                schema,
                name,
                declared_rows,
                engine_planned: false,
                incomplete_rows: None,
                columns: columns.into_iter().map(|c| c.name).collect(),
                skipped_reason: None,
                ranges: vec![],
                rows: None,
                coverage: None,
            };
            let skip = if duplicates.contains(&(
                table.schema.to_ascii_lowercase(),
                table.name.to_ascii_lowercase(),
            )) {
                Some("ambiguous_identifier")
            } else if let Some(reason) = invalid_identifier(&table) {
                Some(reason)
            } else if row_group_counts.is_none() {
                Some("mapping_unavailable")
            } else if d.database.blocks.issues_omitted != 0 {
                Some("block_diagnostics_incomplete")
            } else {
                None
            };
            if let Some(reason) = skip {
                table.skipped_reason = Some(reason.into());
            } else {
                let mut start = 0;
                for (group, count) in row_group_counts.unwrap_or_default().into_iter().enumerate() {
                    let end = start + count;
                    let damaged: Vec<_> = d
                        .segments
                        .iter()
                        .filter(|s| {
                            s.issue_observed
                                && s.schema_name == table.schema
                                && s.table_name == table.name
                                && s.row_group_id == group as u64
                        })
                        .collect();
                    let mut boundaries = BTreeSet::from([start, end]);
                    for s in &damaged {
                        boundaries.extend([start + s.start, start + s.start + s.count]);
                    }
                    let bounds: Vec<_> = boundaries.into_iter().collect();
                    for pair in bounds.windows(2) {
                        let mut excluded = BTreeSet::new();
                        let mut blocks = BTreeSet::new();
                        for s in &damaged {
                            if start + s.start < pair[1] && start + s.start + s.count > pair[0] {
                                blocks.insert(s.block_id);
                                for (i, col) in table.columns.iter().enumerate() {
                                    if *col == s.column_name {
                                        excluded.insert(i);
                                    }
                                }
                            }
                        }
                        let eligible: Vec<_> = (0..table.columns.len())
                            .filter(|i| !excluded.contains(i))
                            .collect();
                        let results = if eligible.is_empty() {
                            vec![]
                        } else {
                            vec![Projection::candidate(eligible)]
                        };
                        table.ranges.push(RowRange {
                            group,
                            start: pair[0],
                            end: pair[1],
                            visible_rows: None,
                            affected_blocks: blocks.into_iter().collect(),
                            excluded: excluded.into_iter().collect(),
                            results,
                            missing: None,
                        });
                    }
                    start = end;
                }
            }
            tables.push(table);
        }
    }
    SalvageReport {
        schema_version: "1".into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        status: "plan".into(),
        scope: "checkpoint_only".into(),
        input_sha256: d.database.input.sha256,
        wal_present: d.wal.is_some(),
        replay: None,
        catalog_status,
        mapping: d.mapping,
        engine_catalog: None,
        backend: None,
        engine_version: None,
        tables,
        selection: None,
        coverage: None,
        rebuilt: None,
        findings: d.findings,
        unknowns: d.unknowns,
    }
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

struct Session<'a> {
    exe: &'a Path,
    dir: &'a Path,
    attempts: usize,
    reused: usize,
    max_parts: usize,
    cache: Option<cache::Cache>,
}

impl Session<'_> {
    fn run(&self, sql: String) -> Result<String, &'static str> {
        let r = execute(
            "salvage",
            self.exe,
            &[
                "-no-agent".into(),
                "-csv".into(),
                "-noheader".into(),
                "-batch".into(),
                "-bail".into(),
                "-init".into(),
                "init.sql".into(),
                ":memory:".into(),
                sql,
            ],
            self.dir,
            self.dir,
            OracleLimits::default(),
        );
        if r.timed_out {
            return Err("timeout");
        }
        if r.error.is_some() || r.exit_code != Some(0) {
            return Err("engine_failed");
        }
        if r.stdout_truncated || !r.stdout_utf8_valid {
            return Err("invalid_engine_response");
        }
        Ok(r.stdout.trim().to_owned())
    }

    fn export(
        &mut self,
        relation: &str,
        names: &[String],
        range: &RowRange,
        columns: Vec<usize>,
    ) -> Projection {
        let mut result = Projection::candidate(columns);
        if self.attempts >= 4096 || (self.cache.is_none() && self.attempts >= self.max_parts) {
            result.status = State::NotAttempted;
            result.reason = Some("attempt_limit".into());
            return result;
        }
        self.attempts += 1;
        let file = format!("part-{:04}.parquet", self.attempts);
        let projection = result
            .columns
            .iter()
            .map(|&i| ident(&names[i]))
            .collect::<Vec<_>>()
            .join(",");
        let (start, end) = (range.start, range.end);
        let select = format!(
            "SELECT rowid AS {ROW_ID},{projection} FROM {relation}
                WHERE rowid >= {start} AND rowid < {end}"
        );
        let metrics = format!(
            "count(*),count(DISTINCT {ROW_ID}),min({ROW_ID}),max({ROW_ID}),bit_xor(hash(*COLUMNS(*)))"
        );
        let key = self.cache.as_ref().map(|c| c.key(&select));
        let dest = self.dir.join(&file);
        let hit = match key.as_ref().map(|k| cache::restore(k, &dest)).transpose() {
            Ok(hit) => hit.unwrap_or(false),
            Err(_) => {
                result.status = State::Failed;
                result.reason = Some("resume_integrity_failed".into());
                return result;
            }
        };
        if hit {
            self.reused += 1;
        } else if self.attempts - self.reused > self.max_parts {
            result.status = State::NotAttempted;
            result.reason = Some("attempt_limit".into());
            return result;
        }
        let copy = if hit {
            String::new()
        } else {
            format!("COPY ({select}) TO '{file}' (FORMAT PARQUET);")
        };
        let sql = format!(
            "ATTACH 'snapshot.duckdb' AS evidence (READ_ONLY);
            {copy}
            SELECT {metrics} FROM ({select}) AS src;"
        );
        let check = format!("SELECT {metrics} FROM read_parquet('{file}');");
        let n = range.visible_rows.unwrap_or(end - start);
        let expected = format!("{n},{n},{start},{},", end - 1);
        let attempt = self
            .run(sql)
            .map_err(|reason| {
                if reason == "engine_failed" {
                    "copy_failed"
                } else {
                    reason
                }
            })
            .and_then(|source| {
                let observed = self.run(check)?;
                if source == observed
                    && observed
                        .strip_prefix(&expected)
                        .is_some_and(|v| v.parse::<u64>().is_ok())
                {
                    Ok(())
                } else {
                    Err("readback_mismatch")
                }
            })
            .and_then(|_| stream_sha256(&self.dir.join(&file)).map_err(|_| "hash_failed"));
        match attempt {
            Ok(hash) => {
                if !hit
                    && let Some(k) = &key
                    && cache::save(k, &dest, &hash).is_err()
                {
                    result.status = State::Failed;
                    result.reason = Some("resume_write_failed".into());
                    return result;
                }
                result.resumed = hit;
                result.status = State::Verified;
                result.file = Some(file);
                result.sha256 = Some(hash);
            }
            Err(reason) => {
                let _ = fs::remove_file(self.dir.join(&file));
                result.status = State::Failed;
                result.reason = Some(reason.into());
            }
        }
        result
    }
}

fn private_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

pub fn salvage(path: &Path, export: Option<(&Path, &Path)>) -> io::Result<SalvageReport> {
    run(
        path,
        export.map(|(exe, out)| (Some(exe), out)),
        false,
        false,
        &Options::default(),
    )
}

pub fn salvage_native(path: &Path, out: &Path) -> io::Result<SalvageReport> {
    run(path, Some((None, out)), false, false, &Options::default())
}

pub fn salvage_wal(path: &Path, exe: &Path, out: &Path) -> io::Result<SalvageReport> {
    run(
        path,
        Some((Some(exe), out)),
        true,
        false,
        &Options::default(),
    )
}

pub fn salvage_auto(path: &Path, exe: &Path, out: &Path) -> io::Result<SalvageReport> {
    run(
        path,
        Some((Some(exe), out)),
        false,
        true,
        &Options::default(),
    )
}

pub fn run(
    path: &Path,
    export: Option<(Option<&Path>, &Path)>,
    include_wal: bool,
    auto: bool,
    options: &Options,
) -> io::Result<SalvageReport> {
    if auto && !matches!(export, Some((Some(_), _))) {
        return Err(io::Error::other(
            "auto requires DuckDB and output directory",
        ));
    }
    if auto && include_wal {
        return Err(io::Error::other("auto only supports checkpoint recovery"));
    }
    options.validate(export, include_wal)?;
    let max_copy = options.max_copy_bytes.unwrap_or(MAX_COPY);
    if let Some((_, out)) = export {
        if out.try_exists()?
            || out == wal_path(path)
            || out.extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("wal") || ext.eq_ignore_ascii_case("duckdb")
            })
        {
            return Err(io::Error::other(
                "use a new output directory, distinct from evidence paths",
            ));
        }
        if fs::metadata(path)?.len() > max_copy {
            return Err(io::Error::other("snapshot exceeds copy budget"));
        }
    }
    let mut layouts = crate::native::Layouts::new();
    let diagnosis = if auto || matches!(export, Some((None, _))) || options.parts() > 256 {
        diagnose_layouts(path, &mut layouts)
    } else {
        diagnose_native(path)
    }
    .map_err(io::Error::other)?;
    let alloc = diagnosis
        .database
        .selected_header
        .as_ref()
        .map(|h| h.block_alloc_size);
    let wal = if include_wal {
        use duckdb_report::{recovery::WalPairing, wal::WalStatus};
        let w = diagnosis
            .wal
            .as_ref()
            .ok_or_else(|| io::Error::other("missing companion WAL"))?;
        let last = w.last_good_flush.map(|f| f.end_offset);
        let end = match options.through_flush.as_deref() {
            None if w.status == WalStatus::Complete && last == Some(w.input.file_size) => last,
            None => None,
            Some("last") => last,
            Some(value) => value.parse::<u64>().ok().filter(|n| {
                last.is_some_and(|l| *n <= l)
                    && (Some(*n) == last || w.confirmed_flushes.iter().any(|f| f.end_offset == *n))
            }),
        };
        if diagnosis.wal_pairing != Some(WalPairing::Matched)
            || end.is_none()
            || w.input.file_size > max_copy
        {
            return Err(io::Error::other(
                "WAL requires matching identifiers and checkpoint, a final Flush or an explicitly selected trusted Flush end",
            ));
        }
        Some((
            w.input
                .sha256
                .clone()
                .ok_or_else(|| io::Error::other("missing WAL hash"))?,
            end.unwrap(),
        ))
    } else {
        None
    };
    let mut report = plan(diagnosis);
    let Some((exe, out)) = export else {
        options.select(&mut report)?;
        return Ok(report);
    };

    report.backend = Some(
        if auto {
            "auto"
        } else if exe.is_some() {
            "duckdb_parquet"
        } else {
            "native_csv"
        }
        .into(),
    );
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let staging = builder.tempdir_in(parent)?;
    let dir = staging.path();
    let source_hash = report
        .input_sha256
        .clone()
        .ok_or_else(|| io::Error::other("no verified input hash"))?;
    let snapshot = dir.join(if include_wal {
        "original.duckdb"
    } else {
        "snapshot.duckdb"
    });
    fs::copy(path, &snapshot)?;
    if stream_sha256(&snapshot).map_err(io::Error::other)? != source_hash {
        return Err(io::Error::other(
            "snapshot hash differs from inspected database",
        ));
    }
    if let Some(exe) = exe {
        let exe = exe.canonicalize()?;
        fs::write(
            dir.join("init.sql"),
            format!(
                "{INIT_SQL}SET memory_limit='512MB'; SET threads=2; SET max_temp_directory_size='256MB';"
            ),
        )?;
        let mut session = Session {
            exe: &exe,
            dir,
            attempts: 0,
            reused: 0,
            max_parts: options.parts(),
            cache: None,
        };
        if session.run("SELECT version();".into()).as_deref() != Ok("v2.0.0") {
            return Err(io::Error::other(
                "trusted DuckDB v2.0.0 CLI preflight failed",
            ));
        }
        if let Some((hash, flush_end)) = &wal {
            let copied = wal_path(&snapshot);
            use std::io::Read;
            let full = dir.join("complete.wal");
            fs::copy(wal_path(path), &full)?;
            let size = fs::metadata(&full)?.len();
            let mut source = fs::File::open(&full)?.take(*flush_end);
            let mut dst = fs::File::create_new(&copied)?;
            if io::copy(&mut source, &mut dst)? != *flush_end {
                return Err(io::Error::other("incomplete WAL prefix"));
            }
            drop(dst);
            let prefix_sha256 = stream_sha256(&copied).map_err(io::Error::other)?;
            if stream_sha256(&full).map_err(io::Error::other)? != *hash {
                return Err(io::Error::other("WAL changed during copy"));
            }
            // Logical materialization compacts deleted slots. Never reuse checkpoint
            // offsets, table definitions or row IDs for the replayed state.
            session.run("ATTACH 'original.duckdb' AS src (READ_ONLY); ATTACH 'snapshot.duckdb' AS dst; COPY FROM DATABASE src TO dst; CHECKPOINT dst; DETACH dst;".into())
                .map_err(|why|io::Error::other(format!("WAL materialization failed ({why})")))?;
            let materialized = dir.join("snapshot.duckdb");
            if wal_path(&materialized).try_exists()?
                || fs::metadata(&materialized)?.len() > max_copy
            {
                return Err(io::Error::other(
                    "incomplete or oversized WAL materialization",
                ));
            }
            let mut fresh = plan(diagnose_native(&materialized).map_err(io::Error::other)?);
            let snapshot_sha256 = fresh
                .input_sha256
                .replace(source_hash.clone())
                .ok_or_else(|| io::Error::other("missing replay snapshot hash"))?;
            fresh.scope = "checkpoint_with_wal".into();
            fresh.wal_present = true;
            fresh.backend = report.backend;
            fresh.replay = Some(duckdb_report::salvage::Replay {
                wal_sha256: hash.clone(),
                flush_end: *flush_end,
                prefix_sha256,
                omitted_bytes: size - *flush_end,
                snapshot_sha256,
            });
            fresh.findings.extend(report.findings);
            fresh.unknowns.extend(report.unknowns);
            report = fresh;
        }
        if let Some(root) = &options.resume_dir {
            if root == out
                || root.as_path() == wal_path(path)
                || root.extension().is_some_and(|e| {
                    e.eq_ignore_ascii_case("wal") || e.eq_ignore_ascii_case("duckdb")
                })
            {
                return Err(io::Error::other(
                    "use a separate resume directory outside evidence paths",
                ));
            }
            session.cache = Some(cache::Cache::open(root, format!("{source_hash}:{wal:?}"))?);
        }
        report.engine_version = Some("v2.0.0".into());
        if report.mapping != "native_checkpoint" {
            inventory::supplement(&session, &mut report);
        }
        options.select(&mut report)?;
        for table in &mut report.tables {
            let relation = format!("evidence.{}.{}", ident(&table.schema), ident(&table.name));
            for range in &mut table.ranges {
                let Some(candidate) = range.results.pop() else {
                    continue;
                };
                let first = session.export(&relation, &table.columns, range, candidate.columns);
                if first.status == State::Failed
                    && first.reason.as_deref() != Some("resume_integrity_failed")
                    && first.columns.len() > 1
                {
                    for i in first.columns {
                        range.results.push(session.export(
                            &relation,
                            &table.columns,
                            range,
                            vec![i],
                        ));
                    }
                } else {
                    range.results.push(first);
                }
            }
        }
    }
    if exe.is_none() {
        options.select(&mut report)?;
    }
    if (exe.is_none() || auto)
        && let Some(alloc) = alloc
    {
        csv::export(
            &snapshot,
            dir,
            alloc,
            layouts,
            &mut report,
            options.parts(),
            options.max_cells.unwrap_or(16_000_000),
        )?;
    }
    for table in &mut report.tables {
        for range in &mut table.ranges {
            let mut missing = range.excluded.clone();
            for p in &range.results {
                if !matches!(p.status, State::Decoded | State::Verified) {
                    missing.extend_from_slice(&p.columns);
                }
            }
            missing.sort_unstable();
            range.missing = Some(missing);
        }
        if !table.engine_planned || table.skipped_reason.is_none() {
            table.incomplete_rows = Some(table.incomplete_rows());
        }
    }
    let mut rebuild_failed = false;
    if options.rebuild {
        let exe = exe
            .ok_or_else(|| io::Error::other("rebuild requires DuckDB"))?
            .canonicalize()?;
        let session = Session {
            dir,
            exe: &exe,
            attempts: 0,
            reused: 0,
            max_parts: 0,
            cache: None,
        };
        match rebuild::build(&session, &report) {
            Ok(artifact) => report.rebuilt = Some(artifact),
            Err(reason) => {
                rebuild_failed = true;
                report.unknowns.push(duckdb_report::Unknown {
                    code: "rebuild_failed".into(),
                    structure_path: "rebuilt".into(),
                    reason: format!("Database rebuild failed ({reason}). Accepted parts retained."),
                });
            }
        }
    }
    for input in [path, snapshot.as_path()] {
        if stream_sha256(input).map_err(io::Error::other)? != source_hash {
            return Err(io::Error::other(
                "database or snapshot changed during salvage, discarding staged results",
            ));
        }
    }
    if let Some(replay) = &report.replay {
        if stream_sha256(&wal_path(&snapshot)).map_err(io::Error::other)? != replay.prefix_sha256 {
            return Err(io::Error::other("WAL prefix changed during recovery"));
        }
        for input in [wal_path(path), dir.join("complete.wal")] {
            if stream_sha256(&input).map_err(io::Error::other)? != replay.wal_sha256 {
                return Err(io::Error::other("WAL changed during export"));
            }
        }
        if stream_sha256(&dir.join("snapshot.duckdb")).map_err(io::Error::other)?
            != replay.snapshot_sha256
        {
            return Err(io::Error::other(
                "materialized database changed during export",
            ));
        }
    }
    report.status = if !rebuild_failed
        && (report.mapping == "native_checkpoint"
            || report.engine_catalog.as_deref() == Some("complete"))
        && report
            .tables
            .iter()
            .all(|t| t.skipped_reason.is_none() && t.incomplete_rows == Some(0))
    {
        if include_wal {
            "verified_replay"
        } else if auto
            && report
                .tables
                .iter()
                .flat_map(|t| &t.ranges)
                .flat_map(|r| &r.results)
                .any(|p| p.status == State::Decoded)
        {
            "decoded_checkpoint"
        } else if exe.is_some() {
            "verified_checkpoint"
        } else {
            "decoded_checkpoint"
        }
    } else {
        "partial"
    }
    .into();
    report.summarize();
    let manifest = serde_json::to_vec_pretty(&report)?;
    // Reserve a fresh directory exclusively. Publish only verified artifacts, manifest last.
    private_directory(out)?;
    for item in report
        .tables
        .iter()
        .flat_map(|t| &t.ranges)
        .flat_map(|r| &r.results)
    {
        if let Some(file) = &item.file {
            fs::rename(dir.join(file), out.join(file))?;
        }
    }
    for rows in report.tables.iter().filter_map(|t| t.rows.as_ref()) {
        fs::rename(dir.join(&rows.file), out.join(&rows.file))?;
    }
    if let Some(db) = &report.rebuilt {
        fs::rename(dir.join(&db.file), out.join(&db.file))?;
    }
    if options.html {
        fs::write(out.join("report.html"), report.html())?;
    }
    fs::write(out.join("manifest.json"), manifest)?;
    Ok(report)
}
