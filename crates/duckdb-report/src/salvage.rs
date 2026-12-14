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
    pub engine_catalog: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    pub engine_version: Option<String>,
    pub tables: Vec<Table>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection: Option<Selection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebuilt: Option<Artifact>,
    pub findings: Vec<Finding>,
    pub unknowns: Vec<Unknown>,
}

#[derive(Debug, Serialize)]
pub struct Replay {
    pub wal_sha256: String,
    pub flush_end: u64,
    pub prefix_sha256: String,
    pub omitted_bytes: u64,
    pub snapshot_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Table {
    pub schema: String,
    pub name: String,
    pub declared_rows: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub engine_planned: bool,
    pub incomplete_rows: Option<u64>,
    pub columns: Vec<String>,
    pub skipped_reason: Option<String>,
    pub ranges: Vec<RowRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<Artifact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<TableCoverage>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visible_rows: Option<u64>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_failure: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub resumed: bool,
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
            engine_failure: None,
            resumed: false,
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
            .map(|r| r.visible_rows.unwrap_or(r.end - r.start))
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
        if let Some(status) = &self.engine_catalog {
            let _ = writeln!(out, "Engine catalog: {status}");
        }
        if let Some(db) = &self.rebuilt {
            let _ = writeln!(
                out,
                "Rebuilt {} · {} rows · SHA-256 {}",
                db.file, db.row_count, db.sha256
            );
        }
        if let Some(s) = &self.selection {
            let _ = writeln!(
                out,
                "Selected {:?}.{:?} · columns {:?} · row group {:?}",
                s.schema, s.table, s.columns, s.row_group
            );
        }
        if let Some(c) = &self.coverage {
            let _ = writeln!(
                out,
                "Selected cells: {}   verified: {}   decoded: {}   missing: {}   resumed parts: {}",
                c.cells, c.verified, c.decoded, c.missing, c.resumed_parts
            );
        }
        if let Some(replay) = &self.replay {
            if replay.omitted_bytes != 0 {
                let _ = writeln!(
                    out,
                    "Selected WAL prefix omits {} trailing bytes.",
                    replay.omitted_bytes
                );
            }
            let _ = writeln!(
                out,
                "Companion WAL included through byte {}. Row IDs belong to the materialized copy.",
                replay.flush_end
            );
        } else if self.wal_present {
            out.push_str("Companion WAL excluded. Later inserts, updates and deletes are outside this snapshot.\n");
        }
        if matches!(self.backend.as_deref(), Some("native_csv" | "auto")) {
            out.push_str("Decoded CSV parts have no engine verification.\n");
        }
        out.push_str("Missing data does not establish permanent loss.\n");
        for t in &self.tables {
            let _ = writeln!(
                out,
                "\n{:?}.{:?}   declared rows: {}   columns: {:?}",
                t.schema,
                t.name,
                if t.engine_planned && t.skipped_reason.is_some() {
                    "unknown".into()
                } else {
                    t.declared_rows.to_string()
                },
                t.columns
            );
            if t.engine_planned {
                out.push_str(
                    "  Visible rows from DuckDB catalog and scan. Physical mapping unavailable.\n",
                );
            }
            if let Some(reason) = &t.skipped_reason {
                let _ = writeln!(out, "  Skipped: {reason}");
            }
            if let Some(incomplete) = t.incomplete_rows {
                let _ = writeln!(out, "  Rows without complete export: {}", incomplete);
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

#[derive(Debug, Serialize)]
pub struct Selection {
    pub schema: String,
    pub table: String,
    pub columns: Vec<usize>,
    pub row_group: Option<usize>,
}

#[derive(Debug, Default, Serialize)]
pub struct Coverage {
    pub cells: u64,
    pub verified: u64,
    pub decoded: u64,
    pub missing: u64,
    pub resumed_parts: u64,
    pub recovered_percent: Option<f64>,
}
impl Coverage {
    fn add(&mut self, other: &Coverage) {
        self.cells = self.cells.saturating_add(other.cells);
        self.verified = self.verified.saturating_add(other.verified);
        self.decoded = self.decoded.saturating_add(other.decoded);
        self.missing = self.missing.saturating_add(other.missing);
        self.resumed_parts += other.resumed_parts;
    }
    fn finish(&mut self) {
        if self.cells > 0 && self.cells < u64::MAX {
            self.recovered_percent = Some(
                ((self.cells - self.missing) as f64 * 10000. / self.cells as f64).round() / 100.,
            );
        }
    }
}
#[derive(Debug, Serialize)]
pub struct TableCoverage {
    pub total: Coverage,
    pub columns: std::collections::BTreeMap<usize, Coverage>,
}
impl SalvageReport {
    pub fn summarize(&mut self) {
        let mut total = Coverage::default();
        for t in &mut self.tables {
            let mut stats = TableCoverage {
                total: Coverage::default(),
                columns: Default::default(),
            };
            let rows = if t.skipped_reason.is_some() {
                t.declared_rows
            } else {
                t.ranges
                    .iter()
                    .map(|r| r.visible_rows.unwrap_or(r.end - r.start))
                    .sum()
            };
            for i in 0..t.columns.len() {
                if self
                    .selection
                    .as_ref()
                    .is_none_or(|s| s.columns.binary_search(&i).is_ok())
                {
                    stats.columns.insert(
                        i,
                        Coverage {
                            cells: rows,
                            ..Default::default()
                        },
                    );
                }
            }
            for r in &t.ranges {
                let n = r.visible_rows.unwrap_or(r.end - r.start);
                for p in &r.results {
                    for i in &p.columns {
                        if let Some(c) = stats.columns.get_mut(i) {
                            match p.status {
                                State::Verified => c.verified += n,
                                State::Decoded => c.decoded += n,
                                _ => {}
                            }
                        }
                    }
                    stats.total.resumed_parts += u64::from(p.resumed);
                }
            }
            for c in stats.columns.values_mut() {
                c.missing = c.cells - c.verified - c.decoded;
                c.finish();
                stats.total.add(c);
            }
            stats.total.finish();
            total.add(&stats.total);
            t.coverage = Some(stats);
        }
        total.finish();
        self.coverage = Some(total);
    }
}

impl SalvageReport {
    pub fn html(&self) -> String {
        use crate::diagnostic::escape;
        let mut out = String::from(include_str!("salvage.html"));
        let _ = write!(
            out,
            "<p>{} · {} · {} · v{}</p><code>SHA-256 {}</code><p><a href='manifest.json'>Open manifest</a>",
            escape(&self.status),
            escape(&self.scope),
            escape(self.backend.as_deref().unwrap_or("plan")),
            escape(&self.tool_version),
            escape(self.input_sha256.as_deref().unwrap_or("unavailable"))
        );
        if let Some(db) = &self.rebuilt {
            let _ = write!(
                out,
                " · <a href='recovered.duckdb'>Rebuilt database · {} rows</a>",
                db.row_count
            );
        }
        out.push_str("</p></header>");
        if let Some(c) = &self.coverage {
            out.push_str("<div class=stats>");
            for (label, val) in [
                ("Selected cells", c.cells),
                ("Verified", c.verified),
                ("Decoded", c.decoded),
                ("Missing", c.missing),
                ("Reused parts", c.resumed_parts),
            ] {
                let _ = write!(out, "<article>{label}<strong>{val}</strong></article>");
            }
            out.push_str("</div>");
            bar(&mut out, c);
            let _ = write!(
                out,
                "<p><i class='dot v'></i>Verified Parquet &nbsp; <i class='dot d'></i>Native decode &nbsp; <i class='dot m'></i>Missing &nbsp; <b>{}</b> recovered</p>",
                percent(c)
            );
        }
        out.push_str("<aside>Coverage counts selected cells in discovered tables with known sizes. Missing cells in a rebuilt database appear as NULL. Entirely missing rows are omitted. Use the manifest to distinguish unknowns from source NULLs.");
        if let Some(w) = &self.replay {
            let _ = write!(
                out,
                "<p>WAL through byte {} · {} trailing bytes excluded. Row IDs belong to the replayed snapshot.</p>",
                w.flush_end, w.omitted_bytes
            );
        } else if self.wal_present {
            out.push_str(
                "<p>Companion WAL excluded. Later writes and deletes may change these results.</p>",
            );
        }
        for f in &self.findings {
            let _ = write!(
                out,
                "<p><b>{}</b> · {}</p>",
                escape(&f.code),
                escape(&f.message)
            );
        }
        for u in &self.unknowns {
            let _ = write!(
                out,
                "<p><b>{}</b> · {}</p>",
                escape(&u.code),
                escape(&u.reason)
            );
        }
        out.push_str("</aside><h2>Tables and row ranges</h2><nav><input type=search aria-label='Filter tables' placeholder='Search schema or table'><label><input type=checkbox> Missing only</label><button>Expand tables</button></nav><section>");
        for t in &self.tables {
            let Some(c) = &t.coverage else {
                continue;
            };
            let missing = c.total.missing > 0 || t.skipped_reason.is_some();
            let _ = write!(
                out,
                "<details data-missing={missing} {}><summary><span>{} · {} missing cells</span>{}.{}</summary>",
                if self.tables.len() == 1 { "open" } else { "" },
                percent(&c.total),
                c.total.missing,
                escape(&t.schema),
                escape(&t.name)
            );
            if let Some(reason) = &t.skipped_reason {
                let _ = write!(out, "<p>Skipped · {}</p>", escape(reason));
            }
            out.push_str("<div class=scroll><table><thead><tr><th>Column</th><th>Verified</th><th>Decoded</th><th>Missing</th><th>Recovered</th></tr></thead><tbody>");
            for (i, col) in &c.columns {
                let _ = write!(
                    out,
                    "<tr><td>{i} · {}</td><td>{}</td><td>{}</td><td>{}</td><td>{}",
                    escape(&t.columns[*i]),
                    col.verified,
                    col.decoded,
                    col.missing,
                    percent(col)
                );
                bar(&mut out, col);
                out.push_str("</td></tr>");
            }
            out.push_str("</tbody></table></div>");
            for r in &t.ranges {
                let missing = r.missing.as_deref().unwrap_or_default();
                let _ = write!(
                    out,
                    "<details data-missing={}><summary>Group {} · rows [{}, {}) · {} missing columns</summary><p>Affected blocks {:?} · missing column indices {:?}</p>",
                    !missing.is_empty(),
                    r.group,
                    r.start,
                    r.end,
                    missing.len(),
                    r.affected_blocks,
                    missing
                );
                for p in &r.results {
                    let _ = write!(
                        out,
                        "<p><code>{:?} · {:?} · {}</code></p>",
                        p.columns,
                        p.status,
                        escape(p.file.as_deref().or(p.reason.as_deref()).unwrap_or(""))
                    );
                }
                out.push_str("</details>");
            }
            out.push_str("</details>");
        }
        out.push_str(r#"</section></main><script>
const [search,only]=document.querySelectorAll('input'), items=[...document.querySelectorAll('section>details')];
function filter(){for(const t of items){t.hidden=!t.firstElementChild.textContent.toLowerCase().includes(search.value.toLowerCase())||(only.checked&&t.dataset.missing!=='true');for(const r of t.querySelectorAll('details'))r.hidden=only.checked&&r.dataset.missing!=='true'}}
search.oninput=only.onchange=filter;
document.querySelector('button').onclick=function(){const expand=items.some(t=>!t.hidden&&!t.open);for(const t of items)if(!t.hidden)t.open=expand;this.textContent=expand?'Collapse tables':'Expand tables'};
</script></html>"#);
        out
    }
}
fn percent(c: &Coverage) -> String {
    c.recovered_percent
        .map_or_else(|| "—".into(), |v| format!("{v:.2}%"))
}
fn bar(out: &mut String, c: &Coverage) {
    out.push_str("<div class=bar>");
    for (class, n) in [("v", c.verified), ("d", c.decoded), ("m", c.missing)] {
        let _ = write!(out, "<i class={class} style='flex-grow:{n}'></i>");
    }
    out.push_str("</div>");
}
