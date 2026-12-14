//! Strict integer subset for storage-69 checkpoint salvage.
use crate::catalog::storage::DataSegment;
use std::ops::Range;

fn shape(ty: u8) -> Option<(usize, bool)> {
    match ty {
        11..=14 => Some((1 << (ty - 11), true)),
        28..=31 => Some((1 << (ty - 28), false)),
        _ => None,
    }
}
fn integer(bytes: &[u8], signed: bool) -> i128 {
    let mut buf = if signed && bytes[bytes.len() - 1] & 128 != 0 {
        [255; 8]
    } else {
        [0; 8]
    };
    buf[..bytes.len()].copy_from_slice(bytes);
    if signed {
        i64::from_le_bytes(buf) as i128
    } else {
        u64::from_le_bytes(buf) as i128
    }
}

/// Decode the requested segment-relative slice. None denotes an unsupported
/// layout or invalid extent. Nullability is decoded independently.
pub fn decode(ty: u8, s: &DataSegment, bytes: &[u8], range: Range<usize>) -> Option<Vec<i128>> {
    let (w, signed) = shape(ty)?;
    let count = usize::try_from(s.count).ok()?;
    if range.start >= range.end
        || range.end > count
        || count > 1_048_576
        || (s.compression != "Constant" && bytes.len() as u64 != s.stored_bytes)
    {
        return None;
    }
    let mut out = Vec::with_capacity(range.len());
    match s.compression {
        "Constant" => out.resize(range.len(), s.constant?),
        "Uncompressed" if s.validity => {
            if bytes.len() < count.div_ceil(8) {
                return None;
            }
            out.extend(range.map(|i| i128::from((bytes[i / 8] >> (i % 8)) & 1)));
        }
        "Uncompressed" if bytes.len() == count * w => {
            out.extend(
                bytes[range.start * w..range.end * w]
                    .chunks_exact(w)
                    .map(|v| integer(v, signed)),
            );
        }
        "RLE" if !s.validity => {
            let split =
                usize::try_from(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?)).ok()?;
            let counts = bytes.get(split..)?;
            let values = bytes.get(8..split)?;
            if counts.len() % 2 != 0 || values.len() != (counts.len() / 2) * w {
                return None;
            }
            let mut pos = 0usize;
            for (v, n) in values.chunks_exact(w).zip(counts.chunks(2)) {
                let len = u16::from_le_bytes(n.try_into().ok()?) as usize;
                if len == 0 || len > count - pos {
                    return None;
                }
                let take = (pos + len)
                    .min(range.end)
                    .saturating_sub(pos.max(range.start));
                out.resize(out.len() + take, integer(v, signed));
                pos += len;
            }
            if pos != count {
                return None;
            }
        }
        "BitPacking" if !s.validity => {
            // Mode 3 stores an arithmetic progression per vector. Reject all
            // other packing modes, including mixed vectors, before publishing.
            let vectors = count.div_ceil(2048);
            let end = u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?);
            if end != bytes.len() as u64 || bytes.len() != 8 + vectors * (2 * w + 4) {
                return None;
            }
            for i in 0..vectors {
                let at = bytes.len() - 4 * (i + 1);
                let tag = u32::from_le_bytes(bytes[at..at + 4].try_into().ok()?);
                let offset = 8 + i * 2 * w;
                if tag >> 24 != 3 || tag & 0xffffff != offset as u32 {
                    return None;
                }
                let base = integer(&bytes[offset..offset + w], signed);
                let step = integer(&bytes[offset + w..offset + 2 * w], true);
                let start = 2048 * i;
                for j in range.start.max(start)..range.end.min(start + 2048) {
                    out.push(base + step * (j - start) as i128);
                }
            }
        }
        _ => return None,
    }
    let bounds = if s.validity {
        0..2
    } else if signed {
        let m = 1i128 << (8 * w - 1);
        -m..m
    } else {
        0..(1i128 << (8 * w))
    };
    out.iter().all(|v| bounds.contains(v)).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn segment(compression: &'static str, stored_bytes: u64, count: u64) -> DataSegment {
        DataSegment {
            compression,
            stored_bytes,
            count,
            start: 0,
            offset: 0,
            block_id: 1,
            validity: false,
            constant: None,
        }
    }
    #[test]
    fn integer_widths_and_masks_are_checked() {
        for ty in 11..=14 {
            let w = 1u64 << (ty - 11);
            let s = segment("Uncompressed", w, 1);
            let bytes = vec![255; w as usize];
            assert_eq!(decode(ty, &s, &bytes, 0..1), Some(vec![-1]));
            assert_eq!(
                decode(ty + 17, &s, &bytes, 0..1),
                Some(vec![(1i128 << (8 * w)) - 1])
            );
            assert_eq!(decode(ty, &s, &[], 0..1), None);
            assert_eq!(decode(ty, &s, &bytes, 0..2), None);
        }
        let mut mask = segment("Uncompressed", 2, 10);
        mask.validity = true;
        assert_eq!(decode(13, &mask, &[128, 2], 6..10), Some(vec![0, 1, 0, 1]));
        mask.stored_bytes = 1;
        assert_eq!(decode(13, &mask, &[128], 6..10), None);
    }
    #[test]
    fn rle_checks_every_run_even_outside_slice() {
        let s = segment("RLE", 14, 5);
        let mut bytes = [10, 0, 0, 0, 0, 0, 0, 0, 254, 6, 3, 0, 2, 0];
        assert_eq!(decode(11, &s, &bytes, 2..5), Some(vec![-2, 6, 6]));
        for bad in [0, 1, 3, 255] {
            bytes[12] = bad;
            assert_eq!(decode(11, &s, &bytes, 0..1), None);
        }
        bytes[0] = 1;
        assert_eq!(decode(11, &s, &bytes, 0..1), None);
    }
    #[test]
    fn bitpacking_rejects_wrong_mode_offset_and_overflow() {
        let s = segment("BitPacking", 14, 5);
        let mut bytes = [14, 0, 0, 0, 0, 0, 0, 0, 10, 254, 8, 0, 0, 3];
        assert_eq!(decode(11, &s, &bytes, 2..5), Some(vec![6, 4, 2]));
        for (i, b) in [(13, 2), (10, 9), (8, 128), (0, 99)] {
            let original = bytes[i];
            bytes[i] = b;
            assert_eq!(decode(11, &s, &bytes, 0..5), None);
            bytes[i] = original;
        }
    }
}
