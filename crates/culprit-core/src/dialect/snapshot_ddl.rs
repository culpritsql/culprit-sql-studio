//! Bind each original catalog row to one exact native schema and table name.
use crate::model::{IndexStat, SnapshotDraft as Snapshot, TableStat};
use culprit_model::{
    catalog::{ColumnInfo, ForeignKey, TableDdl},
    dialect::TableDefinition,
    engine_access::EngineAccess,
};
use std::collections::BTreeMap;

#[derive(Default)]
struct TableRows<'a> {
    columns: Vec<&'a ColumnInfo>,
    indexes: Vec<&'a IndexStat>,
    foreign_keys: Vec<&'a ForeignKey>,
}

pub fn snapshot_table_ddls_for(snapshot: &Snapshot, engine: EngineAccess) -> Vec<TableDdl> {
    let mut catalog: BTreeMap<(&str, &str), TableRows<'_>> = BTreeMap::new();
    for column in &snapshot.columns {
        catalog.entry((&column.schema, &column.table)).or_default().columns.push(column);
    }
    for index in &snapshot.indexes {
        catalog.entry((&index.schema, &index.table)).or_default().indexes.push(index);
    }
    for key in &snapshot.foreign_keys {
        catalog.entry((&key.schema, &key.table)).or_default().foreign_keys.push(key);
    }
    for rows in catalog.values_mut() {
        rows.columns.sort_by_key(|column| column.ordinal);
    }
    let empty = TableRows::default();
    snapshot
        .tables
        .iter()
        .map(|table| {
            let rows = catalog.get(&(table.schema.as_str(), table.name.as_str())).unwrap_or(&empty);
            table_ddl_refs(engine, table, &rows.columns, &rows.indexes, &rows.foreign_keys)
        })
        .collect()
}

fn table_ddl_refs(
    engine: EngineAccess,
    table: &TableStat,
    columns: &[&ColumnInfo],
    indexes: &[&IndexStat],
    outgoing_foreign_keys: &[&ForeignKey],
) -> TableDdl {
    let primary_key = indexes.iter().copied().find(|index| index.is_primary_key);
    let source = crate::native_spec(engine.resolved()).table_ddl_source(table, primary_key);
    TableDefinition {
        table: &table.base,
        columns,
        primary_key: primary_key.map(|index| &index.base),
        outgoing_foreign_keys,
    }
    .render(engine.profile(), source, indexes.iter().map(|index| &index.base))
}

#[cfg(test)]
#[path = "tests/catalog_ddls.rs"]
mod catalog_tests;
