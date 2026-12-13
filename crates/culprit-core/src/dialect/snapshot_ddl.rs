//! Captured and reconstructed table definitions from snapshot catalogs.

use culprit_model::{
    catalog::TableDdl,
    dialect::{TableDdlHooks, TableDdlIndex, TableDdlTarget, table_ddl_for},
};

use crate::model::{IndexStat, SnapshotDraft as Snapshot, TableStat};
use culprit_model::catalog::{ColumnInfo, ForeignKey};

pub fn snapshot_table_ddls_for(
    snapshot: &Snapshot,
    engine: culprit_model::engine_access::EngineAccess,
) -> Vec<TableDdl> {
    snapshot
        .tables
        .iter()
        .map(|table| {
            let mut columns: Vec<&ColumnInfo> = snapshot
                .columns
                .iter()
                .filter(|c| c.schema.eq_ignore_ascii_case(&table.schema) && c.table.eq_ignore_ascii_case(&table.name))
                .collect();
            columns.sort_by_key(|c| c.ordinal);
            let indexes: Vec<&IndexStat> = snapshot
                .indexes
                .iter()
                .filter(|i| i.schema.eq_ignore_ascii_case(&table.schema) && i.table.eq_ignore_ascii_case(&table.name))
                .collect();
            let outgoing: Vec<&ForeignKey> = snapshot
                .foreign_keys
                .iter()
                .filter(|fk| {
                    fk.schema.eq_ignore_ascii_case(&table.schema) && fk.table.eq_ignore_ascii_case(&table.name)
                })
                .collect();
            table_ddl_refs(engine, table, &columns, &indexes, &outgoing)
        })
        .collect()
}

struct NativeTableDdlHooks<'a> {
    native: &'static dyn crate::NativeEngineSpec,
    table: &'a TableStat,
    indexes: &'a [&'a IndexStat],
}

impl TableDdlHooks for NativeTableDdlHooks<'_> {
    fn captured_only(&self) -> Option<culprit_model::i18n::Message> {
        self.native.table_ddl_captured_only()
    }

    fn primary_key_columns(
        &self,
        pk_index_position: usize,
        syntax: &culprit_model::AdviceSyntax,
        out: &mut culprit_model::AdviceSqlBuilder,
    ) {
        self.native.table_ddl_primary_key_columns(self.indexes[pk_index_position], syntax, out)
    }

    fn table_suffix(&self, out: &mut culprit_model::AdviceSqlBuilder) {
        self.native.table_ddl_table_suffix(self.table, out)
    }

    fn leading_note(&self) -> Option<culprit_model::i18n::Message> {
        self.native.table_ddl_leading_note(self.table)
    }

    fn skips_undefined_secondary_indexes(&self) -> bool {
        self.native.table_ddl_skips_undefined_secondary_indexes()
    }
}

fn table_ddl_refs(
    engine: culprit_model::engine_access::EngineAccess,
    table: &TableStat,
    columns: &[&ColumnInfo],
    indexes: &[&IndexStat],
    outgoing_foreign_keys: &[&ForeignKey],
) -> TableDdl {
    let target = TableDdlTarget {
        schema: &table.schema,
        name: &table.name,
        kind: table.kind.as_deref(),
        definition: table.definition.as_deref(),
        is_virtual: table.is_virtual(),
        has_sharding: table.storage.as_ref().and_then(|s| s.docdb.as_ref()).is_some(),
    };
    let index_views: Vec<TableDdlIndex<'_>> = indexes
        .iter()
        .map(|i| TableDdlIndex {
            name: &i.name,
            columns: &i.columns,
            include: &i.include,
            filter: i.filter.as_deref(),
            definition: i.definition.as_deref(),
            is_primary_key: i.is_primary_key,
            is_unique: i.is_unique,
            is_clustered: i.is_clustered,
            has_sharding: i.docdb.is_some(),
        })
        .collect();
    let hooks = NativeTableDdlHooks { native: crate::native_spec(engine.resolved()), table, indexes };
    table_ddl_for(engine.profile(), &target, columns, &index_views, outgoing_foreign_keys, &hooks)
}

#[cfg(test)]
#[path = "tests/catalog_ddls.rs"]
mod catalog_tests;
