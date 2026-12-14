//! Build a data-only database from accepted artifacts and reopen it independently.
use super::{ROW_ID, SalvageReport, Session, State, ident, stream_sha256};
use duckdb_report::salvage::Artifact;
use std::fmt::Write;
use std::fs;

const FILE: &str = "recovered.duckdb";
pub(super) fn build(
    session: &Session<'_>,
    report: &SalvageReport,
) -> Result<Artifact, &'static str> {
    let mut sql = format!(
        "ATTACH 'snapshot.duckdb' AS evidence (READ_ONLY); ATTACH '{FILE}' AS rebuilt; BEGIN;\n"
    );
    let mut checks = String::new();
    let mut counts = Vec::new();
    for t in &report.tables {
        if t.skipped_reason.is_some() {
            continue;
        }
        let partial = t.incomplete_rows != Some(0)
            || report
                .selection
                .as_ref()
                .is_some_and(|s| s.row_group.is_some());
        let schema = ident(&t.schema);
        let relation = format!("{schema}.{}", ident(&t.name));
        let selected = report.selection.as_ref().map_or_else(
            || (0..t.columns.len()).collect::<Vec<_>>(),
            |s| s.columns.clone(),
        );
        let mut names = selected
            .iter()
            .map(|&i| ident(&t.columns[i]))
            .collect::<Vec<_>>();
        if partial {
            names.insert(0, format!("rowid AS {ROW_ID}"));
        }
        let _ = writeln!(
            sql,
            "CREATE SCHEMA IF NOT EXISTS rebuilt.{schema}; CREATE TABLE rebuilt.{relation} AS SELECT {} FROM evidence.{relation} LIMIT 0;",
            names.join(",")
        );
        let mut count = 0u64;
        for r in &t.ranges {
            let mut parts = vec![];
            let mut present = vec![false; t.columns.len()];
            for p in &r.results {
                let Some(file) = p.file.as_deref() else {
                    continue;
                };
                let src = match p.status {
                    State::Verified => format!("read_parquet('{file}')"),
                    State::Decoded if p.columns.len() == 1 => format!(
                        "(SELECT {ROW_ID},value AS {} FROM read_csv('{file}',header=true,allow_quoted_nulls=false,columns={{'{ROW_ID}':'BIGINT','value':'VARCHAR'}}))",
                        ident(&t.columns[p.columns[0]])
                    ),
                    _ => return Err("invalid_part"),
                };
                for &i in &p.columns {
                    present[i] = true;
                }
                parts.push(format!("{src} AS p{}", parts.len()));
            }
            if parts.is_empty() {
                continue;
            }
            let mut sources = parts.into_iter();
            let mut joined = sources.next().unwrap();
            for src in sources {
                let _ = write!(joined, " FULL OUTER JOIN {src} USING ({ROW_ID})");
            }
            let mut fields = selected
                .iter()
                .map(|&i| {
                    if present[i] {
                        ident(&t.columns[i])
                    } else {
                        "NULL".into()
                    }
                })
                .collect::<Vec<_>>();
            if partial {
                fields.insert(0, ROW_ID.into());
            }
            let _ = writeln!(
                sql,
                "INSERT INTO rebuilt.{relation} SELECT {} FROM {joined} ORDER BY {ROW_ID};",
                fields.join(",")
            );
            if sql.len() > 32 * 1024 * 1024 {
                return Err("rebuild_sql_limit");
            }
            count = count
                .checked_add(r.visible_rows.unwrap_or(r.end - r.start))
                .ok_or("row_count_overflow")?;
        }
        counts.push(count);
        let _ = writeln!(
            checks,
            "SELECT count(*),coalesce(bit_xor(hash(*COLUMNS(*))),0) FROM rebuilt.{relation};"
        );
    }
    if counts.is_empty() {
        return Err("no_rebuildable_tables");
    }
    let _ = writeln!(sql, "COMMIT; CHECKPOINT rebuilt; {checks} DETACH rebuilt;");
    let run = |script: String| {
        fs::write(session.dir.join("rebuild.sql"), script).map_err(|_| "script_write_failed")?;
        session.run(".read rebuild.sql".into())
    };
    let before = run(sql)?;
    if before.lines().count() != counts.len() {
        return Err("unexpected_rebuild_response");
    }
    for (line, n) in before.lines().zip(&counts) {
        let (count, hash) = line.split_once(',').ok_or("invalid_rebuild_response")?;
        if count.parse::<u64>().ok() != Some(*n) || hash.parse::<u64>().is_err() {
            return Err("rebuild_count_mismatch");
        }
    }
    if session.dir.join("recovered.duckdb.wal").exists() {
        return Err("uncheckpointed_rebuild");
    }
    let after = run(format!("ATTACH '{FILE}' AS rebuilt (READ_ONLY);\n{checks}"))?;
    if before != after {
        return Err("reopen_mismatch");
    }
    Ok(Artifact {
        file: FILE.into(),
        row_count: counts
            .iter()
            .try_fold(0u64, |a, n| a.checked_add(*n))
            .ok_or("row_count_overflow")?,
        sha256: stream_sha256(&session.dir.join(FILE)).map_err(|_| "rebuild_hash_failed")?,
    })
}
