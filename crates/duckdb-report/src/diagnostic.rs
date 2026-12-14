use crate::{Finding, Unknown, recovery::WalPairing, verify::VerifyReport, wal::WalReport};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Debug, Serialize, Deserialize)]
pub struct Segment {
    pub schema_name: String,
    pub table_name: String,
    pub column_name: String,
    pub row_group_id: u64,
    pub block_id: u64,
    pub start: u64,
    pub count: u64,
    pub compression: String,
    pub additional_block_ids: Vec<u64>,
    #[serde(default)]
    pub issue_observed: bool,
}

#[derive(Debug, Serialize)]
pub struct CatalogColumn {
    pub name: String,
    pub type_id: u8,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CatalogObject {
    Schema {
        offset: u64,
        name: String,
    },
    Table {
        offset: u64,
        schema: String,
        name: String,
        columns: Vec<CatalogColumn>,
        declared_rows: u64,
    },
}

#[derive(Debug, Serialize)]
pub struct CatalogReport {
    pub status: String,
    pub declared_objects: Option<u64>,
    pub stop_offset: Option<u64>,
    pub objects: Vec<CatalogObject>,
}
impl CatalogReport {
    pub fn empty(status: &str) -> Self {
        Self {
            status: status.into(),
            declared_objects: None,
            stop_offset: None,
            objects: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Diagnostic {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<CatalogReport>,
    pub schema_version: String,
    pub tool_version: String,
    pub database: VerifyReport,
    pub wal: Option<WalReport>,
    pub wal_pairing: Option<WalPairing>,
    pub findings: Vec<Finding>,
    pub unknowns: Vec<Unknown>,
    pub mapping: String,
    pub segments: Vec<Segment>,
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn offset(value: Option<u64>) -> String {
    value.map_or_else(|| "none".to_owned(), |v| v.to_string())
}

impl Diagnostic {
    fn pairing_label(&self) -> String {
        self.wal_pairing
            .as_ref()
            .map_or_else(|| "Absent".into(), |p| format!("{p:?}"))
    }

    pub fn text(&self) -> String {
        let mut out = String::from("DuckDB diagnostic report\n");
        let db = &self.database;
        let _ = writeln!(
            out,
            "Main file: {:?}   Blocks scanned: {}   Checksum failures: {}",
            db.status, db.blocks.physical_blocks_scanned, db.blocks.checksum_mismatches
        );
        for chain in &db.meta_chains {
            let _ = writeln!(out, "{}: {:?}", chain.name, chain.status);
        }
        if let Some(wal) = &self.wal {
            let _ = writeln!(
                out,
                "WAL: {:?}   Pairing: {}   Entries: {}",
                wal.status,
                self.pairing_label(),
                wal.summary.total_entries
            );
            let _ = writeln!(
                out,
                "Last continuous Flush end: {}   First unparsed offset: {}",
                offset(wal.last_good_flush.map(|f| f.end_offset)),
                offset(wal.first_unparsed_offset)
            );
        } else {
            out.push_str("Companion WAL: absent\n");
        }
        if let Some(wal) = &self.wal {
            for (kind, count) in &wal.operation_counts {
                let _ = writeln!(out, "  {kind}: {count}");
            }
            if wal.first_unparsed_offset.is_some() {
                out.push_str(
                    "Preserve both files. Compare isolated copies before attempting recovery.\n",
                );
            }
        }
        for f in &self.findings {
            let _ = writeln!(
                out,
                "{:?} {} @ {}  {}",
                f.severity,
                f.code,
                offset(f.location.file_offset),
                f.message
            );
        }
        for u in &self.unknowns {
            let _ = writeln!(out, "{}: {}", u.code, u.reason);
        }
        if let Some(catalog) = &self.catalog {
            let _ = writeln!(
                out,
                "Native checkpoint catalog: {}   Objects: {}/{}   Stop offset: {}",
                catalog.status,
                catalog.objects.len(),
                offset(catalog.declared_objects),
                offset(catalog.stop_offset)
            );
            for object in &catalog.objects {
                match object {
                    CatalogObject::Schema { offset, name } => {
                        let _ = writeln!(out, "  @{offset} schema {name:?}");
                    }
                    CatalogObject::Table {
                        offset,
                        schema,
                        name,
                        columns,
                        declared_rows,
                    } => {
                        let _ = writeln!(
                            out,
                            "  @{offset} table {schema:?}.{name:?} declared_rows={declared_rows}"
                        );
                        for col in columns {
                            let _ = writeln!(out, "    {:?} type_id={}", col.name, col.type_id);
                        }
                    }
                }
            }
        }
        let _ = writeln!(out, "Block mapping: {}", self.mapping);
        for s in &self.segments {
            let _ = writeln!(
                out,
                "Block {} (+{:?})  {:?}.{:?}.{:?}  row group {}  start {}  count {}  {}  issue_observed={}",
                s.block_id,
                s.additional_block_ids,
                s.schema_name,
                s.table_name,
                s.column_name,
                s.row_group_id,
                s.start,
                s.count,
                s.compression,
                s.issue_observed
            );
        }
        out.push_str("Checks cover physical structures. Logical consistency and recoverability remain unverified.\n");
        out
    }

    pub fn html(&self) -> String {
        let db = &self.database;
        let mut html = String::from(include_str!("diagnostic.html"));
        let _ = write!(
            html,
            "<p class='digest'>SHA-256 &nbsp; {}</p><section>",
            escape(db.input.sha256.as_deref().unwrap_or("unavailable"))
        );
        for (title, value) in [
            ("Main file", format!("{:?}", db.status)),
            (
                "Blocks scanned",
                db.blocks.physical_blocks_scanned.to_string(),
            ),
            (
                "WAL",
                self.wal
                    .as_ref()
                    .map_or("Absent".into(), |w| format!("{:?}", w.status)),
            ),
            ("Findings", self.findings.len().to_string()),
        ] {
            let _ = write!(html, "<article>{title}<strong>{value}</strong></article>");
        }
        html.push_str("</section><h2>Physical checks</h2>");
        let _ = write!(
            html,
            "<p>{:.2}% of bytes covered by integrity checks · {} block checksum failures · {} issues omitted</p><progress max='100' value='{}'></progress>",
            db.coverage.integrity_checked_percent,
            db.blocks.checksum_mismatches,
            db.blocks.issues_omitted,
            db.coverage.integrity_checked_percent
        );
        if let Some(wal) = &self.wal {
            let _ = write!(
                html,
                "<h2>Flush timeline</h2><p>Pairing {} · {} entries omitted · Flush boundaries do not prove commit.</p><div class='strip'>",
                self.pairing_label(),
                wal.summary.entries_omitted
            );
            for g in wal.timeline.iter().flatten().take(256) {
                let _ = write!(
                    html,
                    "<span class='{:?}' style='flex-grow:{}' title='[{}, {}) {:?}'></span>",
                    g.status,
                    g.end_offset.saturating_sub(g.start_offset),
                    g.start_offset,
                    g.end_offset,
                    g.status
                );
            }
            html.push_str("</div><p>Teal · flushed &nbsp; Coral · damaged &nbsp; Grey · other groups. First 256 groups shown.</p>");
        }
        html.push_str("<h2>Inspection details</h2><pre>");
        html.push_str(&escape(&self.text()));
        html.push_str("</pre><details><summary>Coverage and unchecked areas</summary><ul>");
        for item in db
            .coverage
            .not_checked
            .iter()
            .chain(&db.coverage.unavailable)
            .chain(&db.coverage.unsupported)
        {
            let _ = write!(html, "<li>{}</li>", escape(item));
        }
        html.push_str("</ul></details></main></body></html>");
        html
    }
}
