//! Opt-in native export. Never hand a damaged segment to a decompressor.
use super::{MAX_PROJECTIONS, Projection, ROW_ID, SalvageReport, State, stream_sha256};
use crate::native::{ColumnLayout, Layouts};
use duckdb_format::{checked_block_location, duckdb_checksum, integer};
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;

struct Blocks {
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
    ) -> Result<Vec<Option<i128>>, &'static str> {
        let len = (rows.end - rows.start) as usize;
        let mut out = Vec::with_capacity(len);
        let mut mask = Vec::with_capacity(len);
        for s in &col.segments {
            let a = s.start.max(rows.start);
            let b = (s.start + s.count).min(rows.end);
            if a >= b {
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
                mask.extend(integer::decode(col.ty, s, data, slice).ok_or("unsupported_validity")?);
            } else if s.compression == "Constant" && s.constant.is_none() {
                out.resize(out.len() + slice.len(), None);
            } else {
                let decoded = integer::decode(col.ty, s, data, slice)
                    .ok_or("unsupported_integer_encoding")?;
                out.extend(decoded.into_iter().map(Some));
            }
        }
        if out.len() != len || mask.len() != len {
            return Err("incomplete_layout");
        }
        for (v, valid) in out.iter_mut().zip(mask) {
            if valid == 0 {
                *v = None;
            } else if v.is_none() {
                return Err("unknown_constant");
            }
        }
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
    };
    let mut attempts = 0;
    let mut budget = 16_000_000u64;
    for table in &mut report.tables {
        if table.ranges.is_empty() {
            continue;
        }
        let groups = layouts
            .remove(&(table.schema.clone(), table.name.clone()))
            .ok_or_else(|| io::Error::other("missing native layout"))?;
        let mut group_start = 0;
        let mut group = None;
        for range in &mut table.ranges {
            if group != Some(range.group) {
                group_start = range.start;
                group = Some(range.group);
            }
            let Some(candidate) = range.results.pop() else {
                continue;
            };
            let mut columns = candidate.columns.into_iter();
            while let Some(index) = columns.next() {
                let mut part = Projection::candidate(vec![index]);
                let col = &groups[range.group][index];
                let count = range.end - range.start;
                if attempts >= MAX_PROJECTIONS
                    || count > budget
                    || count > 1_048_576
                    || blocks.remaining == 0
                {
                    part.columns.extend(columns);
                    part.status = State::NotAttempted;
                    part.reason = Some("native_limit".into());
                    range.results.push(part);
                    break;
                }
                if !matches!(col.ty,11..=14|28..=31) {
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
                        for (id, value) in (range.start..range.end).zip(values) {
                            match value {
                                Some(v) => writeln!(writer, "{id},{v}")?,
                                None => writeln!(writer, "{id},")?,
                            }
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
        }
    }
    Ok(())
}
