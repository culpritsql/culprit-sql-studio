//! Bind each original catalog row to one exact native schema and table name.
use crate::engines::own_catalog::{EngineCatalog, own_catalog};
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
    let renderer = TableDdlRenderer::new(engine);
    snapshot
        .tables
        .iter()
        .map(|table| {
            let rows = catalog.get(&(table.schema.as_str(), table.name.as_str())).unwrap_or(&empty);
            renderer.render(table, &rows.columns, &rows.indexes, &rows.foreign_keys)
        })
        .collect()
}

struct TableDdlRenderer {
    profile: &'static culprit_model::Profile,
    own: &'static dyn EngineCatalog,
}

impl TableDdlRenderer {
    fn new(engine: EngineAccess) -> Self {
        Self { profile: engine.profile(), own: own_catalog(&engine.resolved().id()) }
    }

    fn render(
        &self,
        table: &TableStat,
        columns: &[&ColumnInfo],
        indexes: &[&IndexStat],
        outgoing_foreign_keys: &[&ForeignKey],
    ) -> TableDdl {
        let primary_key = indexes.iter().copied().find(|index| index.is_primary_key);
        let source = self.own.definition_of(table, primary_key);
        TableDefinition {
            table: &table.base,
            columns,
            primary_key: primary_key.map(|index| &index.base),
            outgoing_foreign_keys,
        }
        .render(self.profile, source, indexes.iter().map(|index| &index.base))
    }
}

#[cfg(test)]
#[path = "tests/catalog_ddls.rs"]
mod catalog_tests;

#[cfg(test)]
mod tests {
    use super::snapshot_table_ddls_for;
    use culprit_model::engine_access::EngineAccess;
    use culprit_model::lookup_observer::observe_policy;
    use culprit_portable_roster::{builtin_roster, engine_ids};

    #[test]
    fn one_catalog_policy_renders_all_table_definitions_for_an_owner() {
        let roster = builtin_roster();
        for id in [engine_ids::POSTGRES, engine_ids::MYSQL, engine_ids::MSSQL] {
            let engine = EngineAccess::admitted(roster.require(&id).unwrap());
            let snapshot = crate::analysis::waits::snapshot_with(id.clone());
            assert!(snapshot.tables.len() > 1, "{id}");
            let (definitions, _, lookups, _) = observe_policy(|| snapshot_table_ddls_for(&snapshot, engine));
            assert_eq!(definitions.len(), snapshot.tables.len(), "{id}");
            assert_eq!(lookups, 1, "{id}");
        }
    }
}
