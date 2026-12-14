//! Strict subset of the storage-69 checkpoint catalog. BinarySerializer fields
//! have no general skip length, so a new shape ends the verified prefix.
pub mod storage;

#[derive(Debug, PartialEq)]
pub struct Column<'a> {
    pub name: &'a str,
    pub type_id: u8,
    pub decimal: Option<(u8, u8)>,
}

#[derive(Debug, PartialEq)]
pub enum Object<'a> {
    Schema(&'a str),
    Table {
        schema: &'a str,
        name: &'a str,
        columns: Vec<Column<'a>>,
        declared_rows: u64,
        storage: storage::Pointer,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    ShortInput,
    UnsupportedShape,
    InvalidEncoding,
    Limit,
}

#[derive(Debug)]
pub struct Catalog<'a> {
    pub declared_objects: Option<u64>,
    pub objects: Vec<(usize, Object<'a>)>,
    pub stop: Option<(usize, Stop)>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    columns: usize,
}

type Result<T> = std::result::Result<T, Stop>;
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Stop::InvalidEncoding)?;
        let value = self.bytes.get(self.pos..end).ok_or(Stop::ShortInput)?;
        self.pos = end;
        Ok(value)
    }
    fn expect(&mut self, bytes: &[u8]) -> Result<()> {
        if self.take(bytes.len())? != bytes {
            self.pos -= bytes.len();
            return Err(Stop::UnsupportedShape);
        }
        Ok(())
    }
    fn field(&mut self, id: u16) -> Result<()> {
        self.expect(&id.to_le_bytes())
    }
    fn number(&mut self) -> Result<u64> {
        let mut n = 0;
        for i in 0..10 {
            let b = self.take(1)?[0];
            if i == 9 && b > 1 {
                return Err(Stop::InvalidEncoding);
            }
            n |= u64::from(b & 127) << (7 * i);
            if b < 128 {
                if i != 0 && b == 0 {
                    return Err(Stop::InvalidEncoding);
                }
                return Ok(n);
            }
        }
        Err(Stop::InvalidEncoding)
    }
    fn name(&mut self) -> Result<&'a str> {
        let n = self.number()?;
        if n > 4096 {
            return Err(Stop::Limit);
        }
        let text =
            std::str::from_utf8(self.take(n as usize)?).map_err(|_| Stop::InvalidEncoding)?;
        if text.is_empty() || text.contains('\0') {
            return Err(Stop::InvalidEncoding);
        }
        Ok(text)
    }
    fn object(&mut self) -> Result<Object<'a>> {
        self.field(99)?;
        let kind = self.take(1)?[0];
        if !matches!(kind, 1 | 2) {
            return Err(Stop::UnsupportedShape);
        }
        // Top-level entry and embedded create-info must agree.
        self.expect(&[100, 0, 1, 100, 0, kind, 105, 0, 0])?;
        if kind == 2 {
            self.expect(&[111, 0, 100, 0, 2])?;
            let name = self.name()?;
            self.expect(&[0, 255, 255, 255, 255, 255, 255])?;
            return Ok(Object::Schema(name));
        }
        // Single schema dependency followed by the three-part qualified name.
        self.expect(&[109, 0, 100, 0, 1, 100, 0, 100, 0, 2, 102, 0])?;
        let schema = self.name()?;
        self.expect(&[255, 255, 101, 0])?;
        let db = self.name()?;
        self.expect(&[255, 255, 255, 255, 111, 0, 100, 0, 3])?;
        if self.name()? != db || self.name()? != schema {
            return Err(Stop::UnsupportedShape);
        }
        let name = self.name()?;
        self.expect(&[255, 255, 200, 0])?;
        if self.name()? != name {
            return Err(Stop::UnsupportedShape);
        }
        self.expect(&[201, 0, 100, 0])?;
        let count = self.number()?;
        if count == 0 {
            return Err(Stop::UnsupportedShape);
        }
        if count > (16384 - self.columns) as u64 {
            return Err(Stop::Limit);
        }
        self.columns += count as usize;
        let mut columns = Vec::new();
        for _ in 0..count {
            self.field(100)?;
            let name = self.name()?;
            self.expect(&[101, 0, 100, 0])?;
            let type_id = u8::try_from(self.number()?).map_err(|_| Stop::InvalidEncoding)?;
            let decimal = if type_id == 21 {
                self.expect(&[101, 0, 1, 100, 0, 2, 200, 0])?;
                let width = self.number()?;
                self.field(201)?;
                let scale = self.number()?;
                if !(1..=18).contains(&width) || scale > width {
                    return Err(Stop::UnsupportedShape);
                }
                self.field(u16::MAX)?;
                Some((width as u8, scale as u8))
            } else {
                None
            };
            self.expect(&[255, 255, 103, 0, 0, 104, 0, 0, 255, 255])?;
            columns.push(Column {
                name,
                type_id,
                decimal,
            });
        }
        self.expect(&[255, 255, 255, 255, 101, 0, 100, 0])?;
        let page = self.number()?;
        self.field(101)?;
        let storage = storage::Pointer {
            page,
            offset: self.number()?,
        };
        self.expect(&[255, 255, 102, 0])?;
        let declared_rows = self.number()?;
        self.expect(&[103, 0, 0, 104, 0, 0, 105, 0])?;
        self.number()?;
        self.field(u16::MAX)?;
        Ok(Object::Table {
            schema,
            name,
            columns,
            declared_rows,
            storage,
        })
    }
}

pub fn parse_catalog(bytes: &[u8]) -> Catalog<'_> {
    let mut r = Reader {
        bytes,
        pos: 0,
        columns: 0,
    };
    let mut result = Catalog {
        declared_objects: None,
        objects: Vec::new(),
        stop: None,
    };
    let parsed = (|| {
        r.field(100)?;
        let count = r.number()?;
        result.declared_objects = Some(count);
        for _ in 0..count {
            if result.objects.len() == 4096 {
                return Err(Stop::Limit);
            }
            let pos = r.pos;
            result.objects.push((pos, r.object()?));
        }
        r.field(u16::MAX)
    })();
    if let Err(reason) = parsed {
        result.stop = Some((r.pos, reason));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_short_prefix_stops_before_claiming_a_complete_catalog() {
        let fixture = include_bytes!("../../duckdb-forensics/tests/fixtures/normal.duckdb");
        let payload = &fixture[12304..12504];
        for len in 0..payload.len() {
            let c = parse_catalog(&payload[..len]);
            assert!(c.stop.is_some());
            assert!(c.objects.len() <= 2);
        }
        assert!(parse_catalog(payload).stop.is_none());
    }
    #[test]
    fn varint_overflow_and_unbounded_names_are_rejected() {
        let mut data = vec![100, 0];
        data.extend([255; 10]);
        assert_eq!(parse_catalog(&data).stop.unwrap().1, Stop::InvalidEncoding);
        let mut name = Reader {
            bytes: &[129, 32],
            pos: 0,
            columns: 0,
        };
        assert_eq!(name.name(), Err(Stop::Limit));
    }
}
