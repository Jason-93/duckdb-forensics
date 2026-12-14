//! Bounded UTF-8 decoding for inline strings and DICT_FSST dictionaries.
use crate::{catalog::storage::DataSegment, integer::unpack};
use std::{ops::Range, sync::Arc};

fn word(b: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize)
}

// The FSST header stores symbol counts by length. Codes are assigned to
// lengths 2..8 first, then to single bytes. 255 escapes a literal byte.
fn symbols(header: &[u8]) -> Option<Vec<&[u8]>> {
    if header.get(4..9)? != [10, 20, 52, 1, 0] || header[0] != 1 {
        return None;
    }
    let mut table = Vec::new();
    let mut pos = 17;
    for len in (2..=8).chain([1]) {
        for _ in 0..*header.get(8 + len)? {
            table.push(header.get(pos..pos + len)?);
            pos += len;
        }
    }
    (pos == header.len() && table.len() == header[1] as usize).then_some(table)
}

fn expand(bytes: &[u8], table: &[&[u8]]) -> Option<Arc<str>> {
    let mut result = Vec::new();
    let mut iter = bytes.iter().copied();
    while let Some(code) = iter.next() {
        if code == 255 {
            result.push(iter.next()?);
        } else {
            result.extend_from_slice(table.get(code as usize)?);
        }
    }
    Some(Arc::from(std::str::from_utf8(&result).ok()?))
}

/// Dictionary index zero denotes NULL. Inline strings use the independent validity mask.
pub fn decode(s: &DataSegment, b: &[u8], range: Range<usize>) -> Option<Vec<Option<Arc<str>>>> {
    let n = usize::try_from(s.count).ok()?;
    if range.start >= range.end
        || range.end > n
        || n > 1_048_576
        || b.len() as u64 != s.stored_bytes
        || b.len() > 262144
    {
        return None;
    }
    let size = word(b, 0)?;
    if size > b.len() {
        return None;
    }
    let mut out = Vec::with_capacity(range.len());
    match s.compression {
        "Uncompressed" => {
            let end = word(b, 4)?;
            if end > b.len() || end.checked_sub(size)? < 8 + 4 * n {
                return None;
            }
            let mut prev = 0;
            for i in 0..n {
                let next = word(b, 8 + 4 * i)?;
                // Negative offsets refer to overflow blocks.
                if next < prev || next > size {
                    return None;
                }
                if range.contains(&i) {
                    out.push(Some(Arc::from(
                        std::str::from_utf8(&b[end - next..end - prev]).ok()?,
                    )));
                }
                prev = next;
            }
            if prev != size {
                return None;
            }
        }
        "DICT_FSST" => {
            let entries = word(b, 4)?;
            let lw = *b.get(9)? as usize;
            let iw = *b.get(10)? as usize;
            let mode = b[8];
            let direct = mode == 2;
            if mode > 2
                || !(1..=262144).contains(&entries)
                || !(1..=32).contains(&lw)
                || if direct {
                    iw != 0 || entries != n + 1
                } else {
                    !(1..=32).contains(&iw)
                }
            {
                return None;
            }
            let data = b.get(16..16 + size)?;
            let mut start = (16 + size).next_multiple_of(8);
            let table = if mode == 0 {
                None
            } else {
                let last = start.checked_add(word(b, 12)?)?;
                let table = symbols(b.get(start..last)?)?;
                start = last;
                Some(table)
            };
            let start = start.next_multiple_of(8);
            let end = start + (entries.div_ceil(32) * 4 * lw).next_multiple_of(8);
            let lengths = b.get(start..end)?;
            let ids = b.get(end..)?;
            if ids.len() != n.div_ceil(32) * 4 * iw {
                return None;
            }
            let mut dictionary = Vec::with_capacity(entries);
            let mut pos = 0usize;
            for i in 0..entries {
                let len = unpack(lengths, lw, i)? as usize;
                if i == 0 && len != 0 {
                    return None;
                }
                let next = pos.checked_add(len)?;
                let raw = data.get(pos..next)?;
                dictionary.push(match &table {
                    Some(t) => expand(raw, t)?,
                    None => Arc::from(std::str::from_utf8(raw).ok()?),
                });
                pos = next;
            }
            if pos != size {
                return None;
            }
            for i in range {
                let id = if direct {
                    i + 1
                } else {
                    unpack(ids, iw, i)? as usize
                };
                out.push((id != 0).then_some(dictionary.get(id)?.clone()));
            }
        }
        _ => return None,
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_rejects_invalid_lengths_ids_and_symbol_codes() {
        let mut bytes = include_bytes!("../../duckdb-forensics/tests/fixtures/normal.duckdb")
            [274448..274504]
            .to_vec();
        let mut s = DataSegment {
            start: 0,
            count: 2,
            block_id: 1,
            validity: false,
            stored_bytes: 56,
            offset: 8,
            compression: "DICT_FSST",
            constant: None,
        };
        assert_eq!(
            decode(&s, &bytes, 1..2).unwrap()[0].as_deref(),
            Some("beta")
        );
        for (index, bad) in [
            (0, 255),
            (4, 0),
            (8, 9),
            (9, 0),
            (10, 33),
            (32, 255),
            (48, 3),
            (16, 255),
        ] {
            let original = bytes[index];
            bytes[index] = bad;
            assert!(decode(&s, &bytes, 0..2).is_none(), "{index}");
            bytes[index] = original;
        }
        for end in 0..bytes.len() {
            s.stored_bytes = end as u64;
            assert!(decode(&s, &bytes[..end], 0..2).is_none());
        }
        assert!(expand(&[255], &[]).is_none());
        assert!(expand(&[1], &[b"x"]).is_none());
        assert_eq!(&*expand(&[0, 255, 33], &[b"ok"]).unwrap(), "ok!");
    }
}
