//! Flat DataChunks from the unencrypted v2 Insert, Update and Delete envelopes.
use super::{Cursor, MESSAGE_TERMINATOR};

#[derive(Debug)]
pub struct Change {
    pub path: Vec<u64>,
    pub types: Vec<u8>,
    pub vectors: Vec<Vec<Option<String>>>,
}

impl<'a> Cursor<'a> {
    fn blob(&mut self, expected: usize) -> Option<&'a [u8]> {
        if self.read_u64().ok()? != expected as u64 {
            return None;
        }
        let end = self.position.checked_add(expected)?;
        let slice = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }
    fn vector(&mut self, ty: u8, n: usize) -> Option<Vec<Option<String>>> {
        self.expect_field(100).ok()?;
        let mask = match self.read_u8().ok()? {
            0 => None,
            1 => {
                self.expect_field(101).ok()?;
                Some(self.blob(n.div_ceil(64) * 8)?)
            }
            _ => return None,
        };
        let valid = |i: usize| mask.is_none_or(|m| m[i / 8] & (1 << (i % 8)) != 0);
        let mut out = Vec::with_capacity(n);
        if ty == 25 {
            self.expect_field(107).ok()?;
            let size = usize::try_from(self.read_u64().ok()?).ok()?;
            self.expect_field(108).ok()?;
            let lengths = self.blob(n * 4)?;
            self.expect_field(109).ok()?;
            let mut data = self.blob(size)?;
            for i in 0..n {
                let len = u32::from_le_bytes(lengths[i * 4..i * 4 + 4].try_into().ok()?) as usize;
                let (v, rest) = data.split_at_checked(len)?;
                data = rest;
                out.push(if valid(i) {
                    Some(std::str::from_utf8(v).ok()?.to_owned())
                } else {
                    None
                });
            }
            if !data.is_empty() {
                return None;
            }
        } else {
            let width = match ty {
                10 | 11 | 28 => 1,
                12 | 29 => 2,
                13 | 30 => 4,
                14 | 31 => 8,
                _ => return None,
            };
            self.expect_field(102).ok()?;
            let data = self.blob(n * width)?;
            for (i, bytes) in data.chunks_exact(width).enumerate() {
                if !valid(i) {
                    out.push(None);
                    continue;
                }
                let mut buf = [0u8; 8];
                buf[..width].copy_from_slice(bytes);
                let value = u64::from_le_bytes(buf);
                out.push(Some(match ty {
                    10 if value <= 1 => (value == 1).to_string(),
                    10 => return None,
                    11..=14 => {
                        let shift = 64 - width * 8;
                        (((value << shift) as i64) >> shift).to_string()
                    }
                    _ => value.to_string(),
                }));
            }
        }
        self.expect_field(MESSAGE_TERMINATOR).ok()?;
        Some(out)
    }
}

pub fn decode(bytes: &[u8]) -> Option<Change> {
    let mut c = Cursor::new(bytes);
    c.expect_field(100).ok()?;
    let kind = c.read_u8().ok()?;
    if !matches!(kind, 26..=28) {
        return None;
    }
    c.expect_field(101).ok()?;
    let mut path = vec![];
    if kind == 28 {
        let depth = c.read_u64().ok()?;
        if !(1..=64).contains(&depth) {
            return None;
        }
        for _ in 0..depth {
            path.push(c.read_u64().ok()?);
        }
        c.expect_field(102).ok()?;
    }
    c.expect_field(100).ok()?;
    let n = usize::try_from(c.read_u64().ok()?).ok()?;
    c.expect_field(101).ok()?;
    let count = usize::try_from(c.read_u64().ok()?).ok()?;
    if !(1..=2048).contains(&n) || !(1..=256).contains(&count) || n * count > 65536 {
        return None;
    }
    let mut types = Vec::new();
    for _ in 0..count {
        c.expect_field(100).ok()?;
        types.push(c.read_u8().ok()?);
        c.expect_field(MESSAGE_TERMINATOR).ok()?;
    }
    if kind == 27 && types != [14] || kind == 28 && (count != 2 || types[1] != 14) {
        return None;
    }
    c.expect_field(102).ok()?;
    if c.read_u64().ok()? != count as u64 {
        return None;
    }
    let mut vectors = Vec::new();
    for ty in &types {
        vectors.push(c.vector(*ty, n)?);
    }
    c.expect_field(MESSAGE_TERMINATOR).ok()?;
    c.expect_field(MESSAGE_TERMINATOR).ok()?;
    c.is_empty().then_some(Change {
        path,
        types,
        vectors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flat_integer_vectors_require_complete_envelopes() {
        let b = [
            100, 0, 26, 101, 0, 100, 0, 2, 101, 0, 1, 100, 0, 13, 255, 255, 102, 0, 1, 100, 0, 0,
            102, 0, 8, 1, 0, 0, 0, 2, 0, 0, 0, 255, 255, 255, 255, 255, 255,
        ];
        let result = decode(&b).unwrap();
        assert_eq!(result.vectors[0], vec![Some("1".into()), Some("2".into())]);
        for end in 0..b.len() {
            assert!(decode(&b[..end]).is_none());
        }
        for (i, bad) in [(2, 27), (7, 0), (10, 0), (13, 99), (24, 9)] {
            let mut bytes = b;
            bytes[i] = bad;
            assert!(decode(&bytes).is_none());
        }
    }
}
