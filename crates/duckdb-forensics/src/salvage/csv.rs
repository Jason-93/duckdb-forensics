//! Opt-in native export. Never hand a damaged segment to a decompressor.
use super::{MAX_PROJECTIONS, Projection, ROW_ID, SalvageReport, State, stream_sha256};
use crate::native::{ColumnLayout, Layouts};
use duckdb_format::{checked_block_location, duckdb_checksum, integer};
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;

#[derive(serde::Serialize)]
#[serde(untagged)]
enum Cell {
    Number(i128),
    Text(String),
}

struct Blocks {
    text_left: usize,
    file: File,
    buf: Vec<u8>,
    remaining: usize,
}
impl Blocks {
    fn read(&mut self, id: u64) -> Option<&[u8]> {
        self.remaining = self.remaining.checked_sub(1)?;
        let pos = checked_block_location(id, self.buf.len() as u64).ok()?;
        self.file.seek(SeekFrom::Start(pos)).ok()?;
        self.file.read_exact(&mut self.buf).ok()?;
        let (checksum, data) = self.buf.split_at(8);
        (duckdb_checksum(data).to_le_bytes() == checksum).then_some(data)
    }

    fn values(
        &mut self,
        col: &ColumnLayout,
        rows: Range<u64>,
    ) -> Result<Vec<Option<Cell>>, &'static str> {
        let len = (rows.end - rows.start) as usize;
        let mut out = Vec::with_capacity(len);
        let mut mask = Vec::with_capacity(len);
        let embedded = col
            .segments
            .iter()
            .any(|s| s.compression == "Empty Validity");
        if embedded
            && (col.ty != 25
                || col
                    .segments
                    .iter()
                    .any(|s| !matches!(s.compression, "DICT_FSST" | "Empty Validity")))
        {
            return Err("unsupported_validity");
        }
        let mut text_left = self.text_left;
        for s in &col.segments {
            let a = s.start.max(rows.start);
            let b = (s.start + s.count).min(rows.end);
            if a >= b {
                continue;
            }
            if s.compression == "Empty Validity" {
                mask.resize(mask.len() + (b - a) as usize, 1);
                continue;
            }
            let data = if s.compression == "Constant" {
                &[][..]
            } else {
                let block = self.read(s.block_id).ok_or("block_unavailable")?;
                block
                    .get(s.offset as usize..(s.offset + s.stored_bytes) as usize)
                    .ok_or("invalid_extent")?
            };
            let slice = (a - s.start) as usize..(b - s.start) as usize;
            if s.validity {
                mask.extend(integer::decode(11, s, data, slice).ok_or("unsupported_validity")?);
            } else if col.ty == 25 && s.compression != "Constant" {
                let strings = duckdb_format::varchar::decode(s, data, slice)
                    .ok_or("unsupported_string_encoding")?;
                for value in strings {
                    out.push(if let Some(value) = value {
                        text_left = text_left
                            .checked_sub(value.len())
                            .ok_or("native_text_limit")?;
                        Some(Cell::Text(value.to_string()))
                    } else {
                        None
                    });
                }
            } else if s.compression == "Constant" && s.constant.is_none() {
                out.resize_with(out.len() + slice.len(), || None);
            } else {
                let decoded = integer::decode(col.ty, s, data, slice)
                    .ok_or("unsupported_integer_encoding")?;
                out.extend(decoded.into_iter().map(|v| Some(Cell::Number(v))));
            }
        }
        if out.len() != len || mask.len() != len {
            return Err("incomplete_layout");
        }
        for (v, valid) in out.iter_mut().zip(mask) {
            if valid == 0 {
                *v = None;
            } else if v.is_none() && !embedded {
                return Err("unknown_constant");
            }
        }
        self.text_left = text_left;
        Ok(out)
    }
}

pub(super) fn export(
    snapshot: &Path,
    dir: &Path,
    alloc: u64,
    mut layouts: Layouts,
    report: &mut SalvageReport,
) -> io::Result<()> {
    let mut blocks = Blocks {
        file: File::open(snapshot)?,
        buf: vec![0; alloc as usize],
        remaining: 4096,
        text_left: 64 * 1024 * 1024,
    };
    let mut attempts = 0;
    let mut budget = 16_000_000u64;
    for (tid, table) in report.tables.iter_mut().enumerate() {
        if table.ranges.is_empty() {
            continue;
        }
        let groups = layouts
            .remove(&(table.schema.clone(), table.name.clone()))
            .ok_or_else(|| io::Error::other("missing native layout"))?;
        let rows_file = format!("rows-{tid:04}.jsonl");
        let rows_path = dir.join(&rows_file);
        let mut rows_writer = BufWriter::new(File::create_new(&rows_path)?);
        let mut row_count = 0;
        let mut group_start = 0;
        let mut group = None;
        for range in &mut table.ranges {
            if group != Some(range.group) {
                group_start = range.start;
                group = Some(range.group);
            }
            let mut assembled = Vec::new();
            let Some(candidate) = range.results.pop() else {
                range.missing = Some(range.excluded.clone());
                continue;
            };
            let mut columns = candidate.columns.into_iter();
            while let Some(index) = columns.next() {
                let mut part = Projection::candidate(vec![index]);
                let col = &groups[range.group][index];
                let count = range.end - range.start;
                if attempts >= MAX_PROJECTIONS
                    || count > budget
                    || count * (assembled.len() as u64 + 1) > 2_000_000
                    || count > 1_048_576
                    || blocks.remaining == 0
                {
                    part.columns.extend(columns);
                    part.status = State::NotAttempted;
                    part.reason = Some("native_limit".into());
                    range.results.push(part);
                    break;
                }
                if !matches!(col.ty,11..=14|25|28..=31) {
                    part.status = State::NotAttempted;
                    part.reason = Some("unsupported_type".into());
                    range.results.push(part);
                    continue;
                }
                attempts += 1;
                budget -= count;
                match blocks.values(col, range.start - group_start..range.end - group_start) {
                    Ok(values) => {
                        let file = format!("part-{attempts:04}.csv");
                        let path = dir.join(&file);
                        let mut writer = BufWriter::new(File::create_new(&path)?);
                        writeln!(writer, "{ROW_ID},value")?;
                        for (id, value) in (range.start..range.end).zip(&values) {
                            match value {
                                Some(Cell::Number(v)) => writeln!(writer, "{id},{v}")?,
                                Some(Cell::Text(v)) => {
                                    writeln!(writer, "{id},\"{}\"", v.replace('"', "\"\""))?
                                }
                                None => writeln!(writer, "{id},")?,
                            }
                        }
                        assembled.push((index, values));
                        writer.flush()?;
                        drop(writer);
                        part.sha256 = Some(stream_sha256(&path).map_err(io::Error::other)?);
                        part.file = Some(file);
                        part.status = State::Decoded;
                    }
                    Err(reason) => {
                        part.status = State::Failed;
                        part.reason = Some(reason.into());
                    }
                }
                range.results.push(part);
            }
            let mut missing = range.excluded.clone();
            for p in &range.results {
                if p.status != State::Decoded {
                    missing.extend_from_slice(&p.columns);
                }
            }
            missing.sort_unstable();
            range.missing = Some(missing);
            // Missing keys are unknown. JSON null denotes an observed SQL NULL.
            if !assembled.is_empty() {
                for (i, id) in (range.start..range.end).enumerate() {
                    write!(rows_writer, r#"{{"rowid":{id},"values":{{"#)?;
                    for (n, (index, values)) in assembled.iter().enumerate() {
                        if n > 0 {
                            rows_writer.write_all(b",")?;
                        }
                        write!(rows_writer, r#""{index}":"#)?;
                        serde_json::to_writer(&mut rows_writer, &values[i])?;
                    }
                    writeln!(rows_writer, "}}}}")?;
                    row_count += 1;
                }
            }
        }
        rows_writer.flush()?;
        drop(rows_writer);
        if row_count > 0 {
            table.rows = Some(duckdb_report::salvage::Artifact {
                file: rows_file,
                row_count,
                sha256: stream_sha256(&rows_path).map_err(io::Error::other)?,
            });
        }
    }
    Ok(())
}
