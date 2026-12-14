//! Opt-in native export. Never hand a damaged segment to a decompressor.
use super::{Projection, ROW_ID, SalvageReport, State, stream_sha256};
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
    Bool(bool),
    Float(f32),
    Double(f64),
    Text(String),
}

mod scalar;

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
                if matches!(col.ty, 22 | 23)
                    && !matches!(s.compression, "Constant" | "Uncompressed")
                {
                    return Err("unsupported_float_encoding");
                }
                let decoded = integer::decode(scalar::physical(col)?, s, data, slice)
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
            } else if let Some(Cell::Number(n)) = v {
                let value = scalar::logical(col, *n)?;
                if let Cell::Text(text) = &value {
                    text_left = text_left
                        .checked_sub(text.len())
                        .ok_or("native_text_limit")?;
                }
                *v = Some(value);
            } else if v.is_none() && !embedded {
                return Err("unknown_constant");
            }
        }
        self.text_left = text_left;
        Ok(out)
    }
}

fn retryable(p: &Projection) -> bool {
    p.status == State::Failed && p.reason.as_deref() == Some("copy_failed")
}

pub(super) fn export(
    snapshot: &Path,
    dir: &Path,
    alloc: u64,
    mut layouts: Layouts,
    report: &mut SalvageReport,
    max_parts: usize,
    mut budget: u64,
) -> io::Result<()> {
    let mut blocks = Blocks {
        file: File::open(snapshot)?,
        buf: vec![0; alloc as usize],
        remaining: 4096,
        text_left: 64 * 1024 * 1024,
    };
    let auto = report.backend.as_deref() == Some("auto");
    let mut attempts = 0;

    for (tid, table) in report.tables.iter_mut().enumerate() {
        if table.engine_planned
            || table.ranges.is_empty()
            || (auto && !table.ranges.iter().flat_map(|r| &r.results).any(retryable))
        {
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
            let mut pending = Vec::new();
            range.results.retain(|p| {
                if (!auto && p.status == State::Candidate) || (auto && retryable(p)) {
                    pending.extend_from_slice(&p.columns);
                    false
                } else {
                    true
                }
            });
            let mut columns = pending.into_iter();
            while let Some(index) = columns.next() {
                let mut part = Projection::candidate(vec![index]);
                if auto {
                    part.engine_failure = Some("copy_failed".into());
                }
                let col = &groups[range.group][index];
                let count = range.end - range.start;
                if attempts >= max_parts
                    || count > budget
                    || count > 1_048_576
                    || count * (assembled.len() as u64 + 1) > 2_000_000
                    || blocks.remaining == 0
                {
                    part.columns.extend(columns);
                    part.status = State::NotAttempted;
                    part.reason = Some("native_limit".into());
                    range.results.push(part);
                    break;
                }
                if col.segments.is_empty() {
                    part.status = State::NotAttempted;
                    part.reason = Some("column_layout_unavailable".into());
                    range.results.push(part);
                    continue;
                }
                if !matches!(col.ty,10..=15|19|21..=23|25|28..=31) {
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
                                Some(Cell::Bool(v)) => writeln!(writer, "{id},{v}")?,
                                Some(Cell::Float(v)) => writeln!(writer, "{id},{v}")?,
                                Some(Cell::Double(v)) => writeln!(writer, "{id},{v}")?,
                                Some(Cell::Text(v)) => {
                                    writeln!(writer, "{id},\"{}\"", v.replace('"', "\"\""))?
                                }
                                None => writeln!(writer, "{id},")?,
                            }
                        }
                        if !auto {
                            assembled.push((index, values));
                        }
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
            // Missing keys are unknown. JSON null denotes an observed SQL NULL.
            if !auto && !assembled.is_empty() {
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
