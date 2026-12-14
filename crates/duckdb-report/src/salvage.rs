use crate::{Finding, Unknown};
use serde::Serialize;
use std::fmt::Write;

#[derive(Debug, Serialize)]
pub struct SalvageReport {
    pub schema_version: String,
    pub tool_version: String,
    pub status: String,
    pub scope: String,
    pub input_sha256: Option<String>,
    pub wal_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay: Option<Replay>,
    pub catalog_status: String,
    pub mapping: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    pub engine_version: Option<String>,
    pub tables: Vec<Table>,
    pub findings: Vec<Finding>,
    pub unknowns: Vec<Unknown>,
}

#[derive(Debug, Serialize)]
pub struct Replay {
    pub wal_sha256: String,
    pub flush_end: u64,
    pub snapshot_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Table {
    pub schema: String,
    pub name: String,
    pub declared_rows: u64,
    pub incomplete_rows: Option<u64>,
    pub columns: Vec<String>,
    pub skipped_reason: Option<String>,
    pub ranges: Vec<RowRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<Artifact>,
}

#[derive(Debug, Serialize)]
pub struct Artifact {
    pub file: String,
    pub sha256: String,
    pub row_count: u64,
}

#[derive(Debug, Serialize)]
pub struct RowRange {
    pub group: usize,
    pub start: u64,
    pub end: u64,
    pub affected_blocks: Vec<u64>,
    pub excluded: Vec<usize>,
    pub results: Vec<Projection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing: Option<Vec<usize>>,
}

#[derive(Debug, Serialize)]
pub struct Projection {
    pub columns: Vec<usize>,
    pub status: State,
    pub file: Option<String>,
    pub sha256: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Candidate,
    Verified,
    Decoded,
    Failed,
    NotAttempted,
}

impl Projection {
    pub fn candidate(columns: Vec<usize>) -> Self {
        Self {
            columns,
            status: State::Candidate,
            file: None,
            sha256: None,
            reason: None,
        }
    }
}

impl Table {
    // Each range occurs once even when different projections were exported.
    pub fn incomplete_rows(&self) -> u64 {
        if self.skipped_reason.is_some() {
            return self.declared_rows;
        }
        self.ranges
            .iter()
            .filter(|r| {
                !r.excluded.is_empty()
                    || r.results
                        .iter()
                        .any(|p| !matches!(p.status, State::Verified | State::Decoded))
            })
            .map(|r| r.end - r.start)
            .sum()
    }
}

impl SalvageReport {
    pub fn text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Checkpoint salvage · {}\nCatalog: {}   Mapping: {}",
            self.status, self.catalog_status, self.mapping
        );
        if let Some(replay) = &self.replay {
            let _ = writeln!(
                out,
                "Companion WAL included through byte {}. Row IDs belong to the materialized copy.",
                replay.flush_end
            );
        } else if self.wal_present {
            out.push_str("Companion WAL excluded. Later inserts, updates and deletes are outside this snapshot.\n");
        }
        if self.backend.as_deref() == Some("native_csv") {
            out.push_str("Decoded CSV parts have no engine verification.\n");
        }
        out.push_str("Missing data does not establish permanent loss.\n");
        for t in &self.tables {
            let _ = writeln!(
                out,
                "\n{:?}.{:?}   declared rows: {}   columns: {:?}",
                t.schema, t.name, t.declared_rows, t.columns
            );
            if let Some(reason) = &t.skipped_reason {
                let _ = writeln!(out, "  Skipped: {reason}");
            }
            if self.status != "plan" {
                let _ = writeln!(
                    out,
                    "  Rows without complete export: {}",
                    t.incomplete_rows()
                );
            }
            if let Some(rows) = &t.rows {
                let _ = writeln!(
                    out,
                    "  Reassembled rows: {} ({})",
                    rows.row_count, rows.file
                );
            }
            for r in &t.ranges {
                let _ = writeln!(
                    out,
                    "  Group {} [{}, {})   affected blocks {:?}   excluded column indices {:?}",
                    r.group, r.start, r.end, r.affected_blocks, r.excluded
                );
                for p in &r.results {
                    let _ = writeln!(
                        out,
                        "    {:?} columns {:?} {}",
                        p.status,
                        p.columns,
                        p.file.as_deref().or(p.reason.as_deref()).unwrap_or("")
                    );
                }
            }
        }
        for item in &self.findings {
            let _ = writeln!(out, "{}: {}", item.code, item.message);
        }
        for item in &self.unknowns {
            let _ = writeln!(out, "{}: {}", item.code, item.reason);
        }
        out
    }
}
