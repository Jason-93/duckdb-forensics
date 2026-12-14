use super::{MAX_PROJECTIONS, Projection, RowRange, SalvageReport};
use duckdb_report::salvage::Selection;
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Debug, Default, clap::Args)]
pub struct Options {
    /// Exact base table name (defaults to schema main)
    #[arg(long)]
    pub table: Option<String>,
    #[arg(long, requires = "table")]
    pub schema: Option<String>,
    /// Exact column name. Repeat to select several columns
    #[arg(long = "column", requires = "table")]
    pub columns: Vec<String>,
    /// Zero-based physical row group
    #[arg(long, requires = "table")]
    pub row_group: Option<usize>,
    /// Split contiguous ranges into bounded batches
    #[arg(long)]
    pub batch_rows: Option<u64>,
    /// Attempt budget per backend (default 256, maximum 4096)
    #[arg(long)]
    pub max_parts: Option<usize>,
    /// Maximum main-file snapshot size in bytes (default 16 GiB)
    #[arg(long)]
    pub max_copy_bytes: Option<u64>,
    /// Native decoded cell budget (default 16 million)
    #[arg(long)]
    pub max_cells: Option<u64>,
    /// Private persistent cache of verified Parquet parts
    #[arg(long, requires = "duckdb")]
    pub resume_dir: Option<PathBuf>,
    /// Exact end byte of a trusted Flush, or last
    #[arg(long, requires = "include_wal")]
    pub through_flush: Option<String>,
    /// Build and reopen recovered.duckdb from accepted parts
    #[arg(long, requires = "duckdb")]
    pub rebuild: bool,
    /// Include an offline interactive report.html
    #[arg(long, requires = "output_dir")]
    pub html: bool,
}
impl Options {
    pub fn parts(&self) -> usize {
        self.max_parts.unwrap_or(MAX_PROJECTIONS)
    }
    pub(super) fn validate(
        &self,
        export: Option<(Option<&Path>, &Path)>,
        wal: bool,
    ) -> io::Result<()> {
        if !(1..=4096).contains(&self.parts())
            || self.batch_rows == Some(0)
            || self.max_cells == Some(0)
            || self.max_copy_bytes == Some(0)
        {
            return Err(io::Error::other(
                "use 1..4096 parts and positive batch sizes",
            ));
        }
        if (self.rebuild || self.resume_dir.is_some() || wal)
            && !matches!(export, Some((Some(_), _)))
            || self.through_flush.is_some() && !wal
            || self.html && export.is_none()
        {
            return Err(io::Error::other(
                "missing export backend or incompatible recovery options",
            ));
        }
        if self.table.is_none()
            && (self.schema.is_some() || self.row_group.is_some() || !self.columns.is_empty())
        {
            return Err(io::Error::other("selection requires a table"));
        }
        Ok(())
    }
    pub(super) fn select(&self, report: &mut SalvageReport) -> io::Result<()> {
        if let Some(name) = &self.table {
            let schema = self.schema.as_deref().unwrap_or("main");
            report
                .tables
                .retain(|t| t.schema == schema && &t.name == name);
            if report.tables.len() != 1 {
                return Err(io::Error::other("table unavailable or ambiguous"));
            }
            let t = &mut report.tables[0];
            if let Some(group) = self.row_group {
                t.ranges.retain(|r| r.group == group);
                if t.engine_planned || t.ranges.is_empty() {
                    return Err(io::Error::other("physical row group unavailable"));
                }
            }
            let mut columns = Vec::new();
            for name in &self.columns {
                let i = t
                    .columns
                    .iter()
                    .position(|c| c == name)
                    .ok_or_else(|| io::Error::other("column unavailable"))?;
                if !columns.contains(&i) {
                    columns.push(i);
                }
            }
            columns.sort_unstable();
            if columns.is_empty() {
                columns.extend(0..t.columns.len());
            }
            for r in &mut t.ranges {
                r.excluded.retain(|i| columns.binary_search(i).is_ok());
                for p in &mut r.results {
                    p.columns.retain(|i| columns.binary_search(i).is_ok());
                }
                r.results.retain(|p| !p.columns.is_empty());
            }
            report.selection = Some(Selection {
                schema: schema.into(),
                table: name.clone(),
                columns,
                row_group: self.row_group,
            });
        }
        if let Some(size) = self.batch_rows {
            let mut left = 65536usize;
            let mut indices = 2_000_000usize;
            for t in &mut report.tables {
                for r in std::mem::take(&mut t.ranges) {
                    if r.visible_rows.is_some_and(|n| n != r.end - r.start)
                        && size < r.end - r.start
                    {
                        return Err(io::Error::other(
                            "cannot split sparse row IDs into fixed batches",
                        ));
                    }
                    let mut start = r.start;
                    while start < r.end {
                        let end = start.saturating_add(size).min(r.end);
                        left = left
                            .checked_sub(1)
                            .ok_or_else(|| io::Error::other("too many batches"))?;
                        indices = indices
                            .checked_sub(t.columns.len() + r.affected_blocks.len())
                            .ok_or_else(|| io::Error::other("batch plan too large"))?;
                        t.ranges.push(RowRange {
                            group: r.group,
                            start,
                            end,
                            visible_rows: r.visible_rows.map(|n| n.min(end - start)),
                            excluded: r.excluded.clone(),
                            affected_blocks: r.affected_blocks.clone(),
                            results: r
                                .results
                                .iter()
                                .map(|p| Projection::candidate(p.columns.clone()))
                                .collect(),
                            missing: None,
                        });
                        start = end;
                    }
                }
            }
        }
        Ok(())
    }
}
