//! Supplement incomplete native plans from the read-only, hash-checked snapshot.
use super::{Projection, RowRange, SalvageReport, Session, Table, ident, invalid_identifier};
use std::collections::BTreeMap;

const ATTACH: &str = "ATTACH 'snapshot.duckdb' AS evidence (READ_ONLY);";
// Hex avoids treating SQL identifiers as CSV syntax. The table count guards
// against lost tables in the join, including a missing final table.
const QUERY: &str = "
WITH base AS (
 SELECT database_name,schema_name,table_name,column_count FROM duckdb_tables()
 WHERE database_name='evidence' AND NOT internal
), cols AS (
 SELECT hex(c.schema_name) s,hex(c.table_name) t,hex(c.column_name) c_name,c.column_index i
 FROM duckdb_columns() c JOIN base USING(database_name,schema_name,table_name)
)
SELECT '0','0',coalesce(sum(column_count),0)::VARCHAR,count(*) FROM base
UNION ALL SELECT s,t,c_name,i FROM cols ORDER BY 1,2,4 LIMIT 16386;";

fn name(hex: &str) -> Option<String> {
    if !hex.is_ascii() || !hex.len().is_multiple_of(2) || hex.is_empty() {
        return None;
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    String::from_utf8(bytes).ok()
}

type Catalog = BTreeMap<(String, String), Vec<String>>;
fn parse(s: &str) -> Option<Catalog> {
    let mut lines = s.lines();
    let (width, count) = lines.next()?.strip_prefix("0,0,")?.split_once(',')?;
    let width = width.parse::<usize>().ok()?;
    let count = count.parse::<usize>().ok()?;
    if count > 256 || width > 16384 {
        return None;
    }
    let mut tables = Catalog::new();
    for (n, line) in lines.enumerate() {
        if n >= 16384 {
            return None;
        }
        let mut fields = line.split(',');
        let key = (name(fields.next()?)?, name(fields.next()?)?);
        let column = name(fields.next()?)?;
        let index = fields.next()?.parse::<usize>().ok()?;
        let columns = tables.entry(key).or_default();
        if index != columns.len() + 1 || fields.next().is_some() {
            return None;
        }
        columns.push(column);
    }
    (tables.len() == count && tables.values().map(Vec::len).sum::<usize>() == width)
        .then_some(tables)
}

fn scan(session: &Session, t: &mut Table) -> Result<(), &'static str> {
    if let Some(reason) = invalid_identifier(t) {
        return Err(reason);
    }
    let relation = format!("evidence.{}.{}", ident(&t.schema), ident(&t.name));
    let sql = format!(
        "{ATTACH} SELECT count(*),coalesce(min(rowid),0),coalesce(max(rowid),0) FROM {relation};"
    );
    let counts = session.run(sql)?;
    let mut fields = counts.split(',');
    let mut number = || {
        fields
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or("invalid_row_bounds")
    };
    let n = number()?;
    let start = number()?;
    let end = number()?.checked_add(1).ok_or("invalid_row_bounds")?;
    if fields.next().is_some() || end <= start || end - start < n {
        return Err("invalid_row_bounds");
    }
    t.declared_rows = n;
    if n > 0 {
        t.ranges.push(RowRange {
            group: 0,
            start,
            end,
            visible_rows: Some(n),
            affected_blocks: vec![],
            excluded: vec![],
            missing: None,
            results: vec![Projection::candidate((0..t.columns.len()).collect())],
        });
    }
    Ok(())
}

pub(super) fn supplement(session: &Session, report: &mut SalvageReport) {
    let Some(mut tables) = session
        .run(format!("{ATTACH}{QUERY}"))
        .ok()
        .and_then(|s| parse(&s))
    else {
        report.engine_catalog = Some("unavailable".into());
        return;
    };
    // Never replace known block exclusions or bypass an identifier conflict.
    let mut consistent = true;
    for t in &mut report.tables {
        let Some(columns) = tables.remove(&(t.schema.clone(), t.name.clone())) else {
            t.skipped_reason = Some("catalog_conflict".into());
            t.ranges.clear();
            consistent = false;
            continue;
        };
        if columns != t.columns {
            t.skipped_reason = Some("catalog_conflict".into());
            t.ranges.clear();
            consistent = false;
            continue;
        }
        if t.skipped_reason.as_deref() == Some("mapping_unavailable") {
            t.engine_planned = true;
            t.skipped_reason = scan(session, t).err().map(String::from);
        }
    }
    for ((schema, name), columns) in tables {
        let mut t = Table {
            schema,
            name,
            columns,
            declared_rows: 0,
            engine_planned: true,
            incomplete_rows: None,
            rows: None,
            coverage: None,
            skipped_reason: None,
            ranges: vec![],
        };
        t.skipped_reason = scan(session, &mut t).err().map(String::from);
        report.tables.push(t);
    }
    report.engine_catalog = Some(if consistent { "complete" } else { "conflict" }.into());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_or_misordered_catalog_is_rejected() {
        assert!(parse("0,0,1,1").is_none());
        assert!(parse("0,0,2,1\n61,62,63,1").is_none());
        assert!(parse("0,0,1,1\n61,62,63,2").is_none());
        assert!(parse("0,0,1,1\n61,62,ff,1").is_none());
        assert!(parse("0,0,0,257").is_none());
        assert_eq!(
            parse("0,0,1,1\n61,62,632c22,1").unwrap()[&("a".into(), "b".into())],
            ["c,\""]
        );
    }
}
