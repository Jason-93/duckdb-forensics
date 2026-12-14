use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use duckdb_format::catalog::{Object, Stop, parse_catalog};
use duckdb_format::{
    INVALID_BLOCK, METADATA_BLOCK_COUNT, checked_block_location, duckdb_checksum,
    metadata_block_size, unpack_metadata_pointer,
};
use duckdb_report::diagnostic::{CatalogColumn, CatalogObject, CatalogReport};
use duckdb_report::verify::{MetaChainStatus, VerifyReport};

const MAX_NODES: u64 = 1024;
const MAX_BLOCK_READS: usize = 64;

/// Return bytes only from the verified catalog chain. Recheck the exact buffer
/// being parsed even when the verify pass has already scanned the physical block.
pub fn read_catalog(
    path: &Path,
    db: &VerifyReport,
    mut native: Option<&mut crate::native::NativeMap>,
) -> io::Result<CatalogReport> {
    let unavailable = || CatalogReport::empty("unavailable");
    let Some(header) = &db.selected_header else {
        return Ok(unavailable());
    };
    let Some(chain) = db.meta_chains.iter().find(|c| c.name == "meta_block") else {
        return Ok(unavailable());
    };
    if chain.status == MetaChainStatus::NotPresent {
        return Ok(CatalogReport::empty("absent"));
    }
    if chain.status != MetaChainStatus::Terminated
        || chain.verified_nodes == 0
        || !db.observations.iter().any(|o| {
            o.name == "checksum_status" && o.structure_path == "main_header" && o.value == "valid"
        })
    {
        return Ok(unavailable());
    }
    if chain.verified_nodes > MAX_NODES {
        return Ok(CatalogReport::empty("limit"));
    }
    let mut file = File::open(path)?;
    let alloc = header.block_alloc_size;
    let meta = metadata_block_size(alloc) as usize;
    let mut block = vec![0u8; alloc as usize];
    let mut cached = None;
    let mut reads = 0;
    let mut payload = Vec::new();
    let mut offsets = Vec::new();
    let mut pointer = header.meta_block;
    for _ in 0..chain.verified_nodes {
        let (id, slot) = unpack_metadata_pointer(pointer);
        if id >= header.block_count || slot >= METADATA_BLOCK_COUNT {
            return Ok(unavailable());
        }
        let Ok(start) = checked_block_location(id, alloc) else {
            return Ok(unavailable());
        };
        if cached != Some(id) {
            if reads == MAX_BLOCK_READS {
                return Ok(CatalogReport::empty("limit"));
            }
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(&mut block)?;
            if duckdb_checksum(&block[8..]).to_le_bytes() != block[..8] {
                return Ok(unavailable());
            }
            cached = Some(id);
            reads += 1;
        }
        let at = 8 + slot as usize * meta;
        let page = &block[at..at + meta];
        pointer = u64::from_le_bytes(page[..8].try_into().unwrap());
        payload.extend_from_slice(&page[8..]);
        offsets.push(start + at as u64 + 8);
    }
    if pointer != INVALID_BLOCK {
        return Ok(unavailable());
    }
    let physical = |pos: usize| {
        offsets
            .get(pos / (meta - 8))
            .map(|base| base + (pos % (meta - 8)) as u64)
    };
    let catalog = parse_catalog(&payload);
    let mut report = CatalogReport::empty(match catalog.stop {
        None => "decoded",
        Some((_, Stop::Limit)) => "limit",
        Some((_, Stop::ShortInput)) => "short_input",
        Some((_, Stop::InvalidEncoding)) => "invalid_encoding",
        Some((_, Stop::UnsupportedShape)) => "unsupported_shape",
    });
    report.declared_objects = catalog.declared_objects;
    report.stop_offset = catalog.stop.and_then(|(pos, _)| physical(pos));
    let mut pages = crate::native::Pages::new(&mut file, header);
    for (pos, object) in catalog.objects {
        let Some(offset) = physical(pos) else {
            return Ok(unavailable());
        };
        let row_group_counts = native
            .as_deref_mut()
            .and_then(|mapping| mapping.add(&mut pages, report.objects.len(), &object));
        report.objects.push(match object {
            Object::Schema(name) => CatalogObject::Schema {
                offset,
                name: name.into(),
            },
            Object::Table {
                schema,
                name,
                columns,
                declared_rows,
                ..
            } => CatalogObject::Table {
                offset,
                row_group_counts,
                schema: schema.into(),
                name: name.into(),
                declared_rows,
                columns: columns
                    .into_iter()
                    .map(|c| CatalogColumn {
                        name: c.name.into(),
                        type_id: c.type_id,
                    })
                    .collect(),
            },
        });
    }
    Ok(report)
}
