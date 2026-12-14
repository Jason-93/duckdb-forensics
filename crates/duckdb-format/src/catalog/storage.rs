//! Bounded storage-69 metadata subset. Constant values stay internal to explicit column decoding.
use super::{Reader, Result, Stop};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer {
    pub page: u64,
    pub offset: u64,
}

#[derive(Debug)]
pub struct RowGroup {
    pub start: u64,
    pub count: u64,
    pub columns: Vec<Pointer>,
}

#[derive(Debug)]
pub struct DataSegment {
    pub start: u64,
    pub count: u64,
    pub block_id: u64,
    pub validity: bool,
    pub stored_bytes: u64,
    pub offset: u64,
    // Only available from column_layout. Never serialized in diagnostic reports.
    pub constant: Option<i128>,
    pub compression: &'static str,
}

fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Stop::UnsupportedShape)
    }
}

impl Reader<'_> {
    fn next_field(&self) -> Result<u16> {
        let b = self
            .bytes
            .get(self.pos..self.pos + 2)
            .ok_or(Stop::ShortInput)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn property(&mut self, id: u16) -> Result<u64> {
        self.field(id)?;
        self.number()
    }
    fn optional_number(&mut self, id: u16) -> Result<u64> {
        if self.next_field()? == id {
            self.property(id)
        } else {
            Ok(0)
        }
    }
    fn skip_list(&mut self, id: u16) -> Result<()> {
        if self.next_field()? == id {
            let length = self.property(id)?;
            if length > 4096 {
                return Err(Stop::Limit);
            }
            for _ in 0..length {
                self.number()?;
            }
        }
        Ok(())
    }

    fn pointer(&mut self) -> Result<Pointer> {
        let page = self.property(100)?;
        let offset = self.property(101)?;
        self.field(u16::MAX)?;
        Ok(Pointer { page, offset })
    }
    // Min/max values can be signed. Consume the bounded encoding without
    // converting it or exposing any statistics from the original table.
    fn skip_scalar(&mut self) -> Result<()> {
        for _ in 0..10 {
            if self.take(1)?[0] < 128 {
                return Ok(());
            }
        }
        Err(Stop::InvalidEncoding)
    }
    fn statistics(&mut self, ty: u8) -> Result<Option<i128>> {
        let nulls = self.property(100)?;
        let values = self.property(101)?;
        require(nulls <= 1 && values <= 1)?;
        let mut bounds = [None; 2];
        self.property(102)?;
        self.field(103)?;
        match ty {
            10..=15 | 19 | 21..=23 | 28..=31 => {
                for (slot, id) in bounds.iter_mut().zip([200, 201]) {
                    self.field(id)?;
                    require(self.property(100)? == 1)?;
                    self.field(101)?;
                    if matches!(ty, 22 | 23) {
                        let mut bytes = [0; 8];
                        let width = if ty == 22 { 4 } else { 8 };
                        bytes[..width].copy_from_slice(self.take(width)?);
                        *slot = Some(u64::from_le_bytes(bytes) as i128);
                        self.field(u16::MAX)?;
                        continue;
                    }
                    let begin = self.pos;
                    self.skip_scalar()?;
                    let raw = &self.bytes[begin..self.pos];
                    let mut n = 0i128;
                    for (i, b) in raw.iter().enumerate() {
                        n |= i128::from(b & 127) << (7 * i);
                    }
                    if ty < 28 && raw[raw.len() - 1] & 64 != 0 {
                        n -= 1i128 << (7 * raw.len());
                    }
                    *slot = Some(n);
                    self.field(u16::MAX)?;
                }
            }
            25 => {
                self.property(204)?;
                require(self.property(205)? == 24)?;
                self.take(24)?;
                self.property(206)?;
                self.property(207)?;
            }
            // A validity mask has empty type-specific statistics.
            0 => {}
            _ => return Err(Stop::UnsupportedShape),
        }
        self.expect(&[255, 255, 255, 255])?;
        Ok(if ty == 0 && nulls != values {
            Some(i128::from(values))
        } else if values == 1 && bounds[0] == bounds[1] {
            bounds[0]
        } else {
            None
        })
    }

    fn data_pointers(&mut self, ty: u8, rows: u64) -> Result<Vec<DataSegment>> {
        let n = self.property(100)?;
        if n > 1024 {
            return Err(Stop::Limit);
        }
        let mut segments = Vec::new();
        let mut start = 0u64;
        for _ in 0..n {
            let count = self.property(101)?;
            require(count > 0 && count <= rows - start)?;
            self.field(102)?;
            self.field(100)?;
            // A physical block ID is a signed LEB128. Only -1 is an accepted
            // sentinel. A positive ID may need a zero sign-extension byte.
            let begin = self.pos;
            self.skip_scalar()?;
            let raw = &self.bytes[begin..self.pos];
            let constant = raw == [127];
            let mut block_id = 0;
            if !constant {
                if raw.len() > 1 && raw[raw.len() - 1] == 0 {
                    require(raw[raw.len() - 2] & 64 != 0)?;
                }
                require(raw[raw.len() - 1] & 64 == 0 && raw.len() <= 9)?;
                for (i, b) in raw.iter().enumerate() {
                    block_id |= u64::from(b & 127) << (7 * i);
                }
            }
            let offset = self.optional_number(101)?;
            self.field(u16::MAX)?;
            let codec = self.property(103)?;
            let compression = match codec {
                1 => "Uncompressed",
                2 => "Constant",
                3 => "RLE",
                6 => "BitPacking",
                14 if ty == 0 => "Empty Validity",
                10 if matches!(ty, 22 | 23) => "ALP",
                15 => "DICT_FSST",
                _ => return Err(Stop::UnsupportedShape),
            };
            require(constant == matches!(codec, 2 | 14))?;
            self.field(104)?;
            let value = self.statistics(ty)?;
            require(self.property(106)? == 1)?;
            let stored_bytes = self.number()?;
            self.field(u16::MAX)?;
            if !constant {
                require(stored_bytes > 0)?;
            } else {
                block_id = crate::INVALID_BLOCK;
            }
            segments.push(DataSegment {
                start,
                count,
                block_id,
                validity: ty == 0,
                stored_bytes,
                offset,
                compression,
                constant: if constant { value } else { None },
            });
            start += count;
        }
        require(start == rows)?;
        Ok(segments)
    }
}

pub fn column_segments(
    bytes: &[u8],
    ty: u8,
    rows: u64,
) -> std::result::Result<Vec<DataSegment>, Stop> {
    let mut segments = column_layout(bytes, ty, rows)?;
    segments.retain(|s| s.block_id != crate::INVALID_BLOCK);
    Ok(segments)
}

/// Includes constant data and validity runs, which have no physical block.
pub fn column_layout(
    bytes: &[u8],
    ty: u8,
    rows: u64,
) -> std::result::Result<Vec<DataSegment>, Stop> {
    let mut r = Reader {
        bytes,
        pos: 0,
        columns: 0,
    };
    require(ty != 0)?;
    let mut segments = r.data_pointers(ty, rows)?;
    r.field(101)?;
    segments.extend(r.data_pointers(0, rows)?);
    r.expect(&[255, 255, 255, 255])?;
    Ok(segments)
}

pub fn row_groups(
    bytes: &[u8],
    types: &[u8],
    rows: u64,
) -> std::result::Result<Vec<RowGroup>, Stop> {
    let mut r = Reader {
        bytes,
        pos: 0,
        columns: 0,
    };
    require(!types.is_empty() && r.property(100)? == types.len() as u64)?;
    for &ty in types {
        require(ty != 0)?;
        r.expect(&[1, 100, 0])?;
        r.statistics(ty)?;
        if ty == 10 && r.next_field()? == u16::MAX {
            r.field(u16::MAX)?;
            continue;
        }
        r.expect(&[101, 0, 1])?;
        r.optional_number(100)?;
        r.optional_number(101)?;
        r.expect(&[102, 0, 1, 100, 0, 2, 101, 0, 64])?;
        r.take(64)?;
        r.expect(&[255; 6])?;
    }
    r.expect(&[101, 0, 1, 100, 0, 1, 101, 0])?;
    r.take(8)?;
    r.expect(&[255, 255, 101, 0, 1, 200, 0, 128, 16, 255, 255, 255, 255])?;
    let n = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
    if n > 4096 / types.len() as u64 {
        return Err(Stop::Limit);
    }
    let mut groups = Vec::new();
    let mut start = 0;
    for _ in 0..n {
        require(r.property(100)? == start)?;
        let count = r.property(101)?;
        require(count > 0 && count <= rows - start)?;
        require(r.property(102)? == types.len() as u64)?;
        let mut columns = Vec::new();
        for _ in types {
            columns.push(r.pointer()?);
        }
        r.expect(&[103, 0, 0, 104, 0, 1])?;
        // Wide groups may carry extra metadata lists. Consume their bounded
        // integer encodings only. The actual reads use field 102 exclusively.
        r.skip_list(105)?;
        require(r.property(106)? == 1)?;
        r.skip_list(107)?;
        r.field(u16::MAX)?;
        groups.push(RowGroup {
            start,
            count,
            columns,
        });
        start += count;
    }
    require(start == rows)?;
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_metadata_and_count_mismatches_never_yield_segments() {
        let page =
            &include_bytes!("../../../duckdb-forensics/tests/fixtures/normal.duckdb")[16384..20472];
        for end in 8..113 {
            assert!(column_segments(&page[8..end], 13, 2).is_err());
        }
        assert!(column_segments(&page[8..113], 13, 3).is_err());
        assert!(row_groups(&page[237..], &[13, 25], 3).is_err());
        assert!(row_groups(&page[237..], &[13], 2).is_err());
        assert!(row_groups(&page[237..], &[], 0).is_err());
        assert!(matches!(
            column_segments(&[100, 0, 129, 8], 13, 1),
            Err(Stop::Limit)
        ));
    }
    #[test]
    fn committed_fixture_maps_shared_data_block() {
        let page =
            &include_bytes!("../../../duckdb-forensics/tests/fixtures/normal.duckdb")[16384..20472];
        let groups = row_groups(&page[237..], &[13, 25], 2).unwrap();
        assert_eq!(groups.len(), 1);
        for (i, ty) in [13, 25].into_iter().enumerate() {
            let p = groups[0].columns[i];
            let segs = column_segments(&page[p.offset as usize..], ty, 2).unwrap();
            assert_eq!(segs.len(), 1);
            assert_eq!((segs[0].block_id, segs[0].offset), (1, i as u64 * 8));
        }
    }
}
