//! Resolve checkpoint metadata without ever interpreting a data block as row values.
use duckdb_format::catalog::{
    Column, Stop,
    storage::{DataSegment, Pointer, column_layout, row_groups},
};
use duckdb_format::{
    INVALID_BLOCK, METADATA_BLOCK_COUNT, checked_block_location, duckdb_checksum,
    metadata_block_size, unpack_metadata_pointer,
};
use duckdb_report::{Unknown, diagnostic::Segment, verify::SelectedHeaderReport};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub struct ColumnLayout {
    pub ty: u8,
    pub decimal: Option<(u8, u8)>,
    pub segments: Vec<DataSegment>,
}
pub type Layouts = HashMap<(String, String), Vec<Vec<ColumnLayout>>>;

#[derive(Default)]
pub struct NativeMap {
    pub layouts: Option<Layouts>,
    pub segments: Vec<Segment>,
    pub unknowns: Vec<Unknown>,
}

/// Cache only verified metadata. Limit both distinct physical blocks and the
/// cumulative work of decoding overlapping or repeated logical streams.
pub struct Pages<'a> {
    pub file: &'a mut File,
    pub header: &'a SelectedHeaderReport,
    cache: HashMap<u64, Vec<u8>>,
    reads: usize,
    remaining: usize,
    layout_budget: usize,
}
struct MappedTable {
    groups: Vec<Vec<ColumnLayout>>,
    segments: Vec<Segment>,
    group_rows: Vec<u64>,
}
impl<'a> Pages<'a> {
    pub fn new(file: &'a mut File, header: &'a SelectedHeaderReport) -> Self {
        Self {
            file,
            header,
            cache: HashMap::new(),
            reads: 64,
            remaining: 4096,
            layout_budget: 16384,
        }
    }
    fn read<T>(
        &mut self,
        p: Pointer,
        parse: impl Fn(&[u8]) -> Result<T, Stop>,
    ) -> Result<T, &'static str> {
        let alloc = self.header.block_alloc_size;
        let size = metadata_block_size(alloc);
        let mut page = p.page;
        let mut skip = p.offset;
        let mut visited = HashSet::new();
        let mut data = Vec::new();
        loop {
            if self.remaining == 0 || visited.len() >= 32 {
                return Err("metadata_budget");
            }
            self.remaining -= 1;
            let (id, slot) = unpack_metadata_pointer(page);
            if id >= self.header.block_count
                || slot >= METADATA_BLOCK_COUNT
                || skip < 8
                || skip >= size
            {
                return Err("invalid_metadata_pointer");
            }
            if !visited.insert(page) {
                return Err("metadata_cycle");
            }
            if let std::collections::hash_map::Entry::Vacant(entry) = self.cache.entry(id) {
                if self.reads == 0 {
                    return Err("metadata_budget");
                }
                self.reads -= 1;
                let pos =
                    checked_block_location(id, alloc).map_err(|_| "invalid_metadata_pointer")?;
                let mut buf = vec![0; alloc as usize];
                self.file
                    .seek(SeekFrom::Start(pos))
                    .and_then(|_| self.file.read_exact(&mut buf))
                    .map_err(|_| "metadata_read_failed")?;
                if duckdb_checksum(&buf[8..]).to_le_bytes() != buf[..8] {
                    return Err("metadata_checksum_failed");
                }
                entry.insert(buf);
            }
            let base = (8 + slot * size) as usize;
            let bytes = &self.cache[&id][base..base + size as usize];
            data.extend_from_slice(&bytes[skip as usize..]);
            match parse(&data) {
                Ok(value) => return Ok(value),
                Err(Stop::ShortInput) => {
                    page = u64::from_le_bytes(bytes[..8].try_into().unwrap());
                    if page == INVALID_BLOCK {
                        return Err("short_metadata");
                    }
                    skip = 8;
                }
                Err(Stop::Limit) => return Err("metadata_budget"),
                Err(_) => return Err("unsupported_storage_shape"),
            }
        }
    }

    fn table(
        &mut self,
        storage: Pointer,
        rows: u64,
        columns: &[Column<'_>],
        identity: (&str, &str),
        salvage: bool,
        budget: usize,
    ) -> Result<MappedTable, &'static str> {
        let (schema, name) = identity;
        let types: Vec<_> = columns.iter().map(|c| c.type_id).collect();
        let groups = self.read(storage, |bytes| row_groups(bytes, &types, rows))?;
        let group_rows = groups.iter().map(|g| g.count).collect();
        let mut out = Vec::new();
        let mut layouts = Vec::new();

        let alloc = self.header.block_alloc_size;
        for (group_id, g) in groups.into_iter().enumerate() {
            let mut cols = Vec::new();
            for (col, pointer) in columns.iter().zip(g.columns) {
                // Each column starts at its own checked pointer. Only export mode
                // may keep siblings when a column encoding is unrecognized.
                let segments =
                    match self.read(pointer, |bytes| column_layout(bytes, col.type_id, g.count)) {
                        Ok(s) => s,
                        Err("unsupported_storage_shape") if salvage => Vec::new(),
                        Err(e) => return Err(e),
                    };
                self.layout_budget = self
                    .layout_budget
                    .checked_sub(segments.len())
                    .ok_or("segment_limit")?;
                for s in &segments {
                    if s.block_id == INVALID_BLOCK {
                        continue;
                    }
                    if out.len() >= budget {
                        return Err("segment_limit");
                    }
                    if s.block_id >= self.header.block_count
                        || s.offset >= alloc - 8
                        || s.stored_bytes > alloc - 8 - s.offset
                    {
                        return Err("invalid_data_pointer");
                    }
                    let physical = checked_block_location(s.block_id, alloc)
                        .ok()
                        .and_then(|v| v.checked_add(8 + s.offset))
                        .ok_or("invalid_data_pointer")?;
                    out.push(Segment {
                        schema_name: schema.into(),
                        table_name: name.into(),
                        column_name: col.name.into(),
                        row_group_id: group_id as u64,
                        row_group_start: Some(g.start),
                        block_id: s.block_id,
                        validity: s.validity,
                        stored_bytes: Some(s.stored_bytes),
                        block_offset: Some(s.offset),
                        file_offset: Some(physical),
                        start: s.start,
                        count: s.count,
                        compression: s.compression.into(),
                        additional_block_ids: Vec::new(),
                        issue_observed: false,
                    });
                }
                cols.push(ColumnLayout {
                    ty: col.type_id,
                    decimal: col.decimal,
                    segments,
                });
            }
            layouts.push(cols);
        }
        Ok(MappedTable {
            groups: layouts,
            segments: out,
            group_rows,
        })
    }
}

impl NativeMap {
    // Publish a table atomically. Never silently omit an undecodable column.
    pub fn add(
        &mut self,
        pages: &mut Pages<'_>,
        index: usize,
        object: &duckdb_format::catalog::Object<'_>,
    ) -> Option<Vec<u64>> {
        let duckdb_format::catalog::Object::Table {
            schema,
            name,
            columns,
            declared_rows,
            storage,
        } = object
        else {
            return None;
        };
        match pages.table(
            *storage,
            *declared_rows,
            columns,
            (schema, name),
            self.layouts.is_some(),
            (if self.layouts.is_some() { 4096 } else { 256 }) - self.segments.len(),
        ) {
            Ok(table) => {
                if let Some(layouts) = &mut self.layouts {
                    let omitted = table
                        .groups
                        .iter()
                        .flatten()
                        .filter(|c| c.segments.is_empty())
                        .count();
                    if omitted > 0 {
                        self.unknowns.push(Unknown{
                            code:"native_columns_unmapped".into(),
                            structure_path:format!("catalog.objects[{index}]"),
                            reason:format!("{omitted} column streams have unsupported layouts. Block coverage is incomplete."),
                        });
                    }
                    layouts.insert((schema.to_string(), name.to_string()), table.groups);
                }
                self.segments.extend(table.segments);
                Some(table.group_rows)
            }
            Err(reason) => {
                self.unknowns.push(Unknown {
                    code: format!("native_{reason}"),
                    structure_path: format!("catalog.objects[{index}]"),
                    reason: format!(
                        "Checkpoint mapping omitted for {schema:?}.{name:?} ({reason})."
                    ),
                });
                None
            }
        }
    }
}
