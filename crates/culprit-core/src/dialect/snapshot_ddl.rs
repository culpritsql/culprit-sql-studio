//! Captured and reconstructed table definitions from snapshot catalogs.

pub use culprit_model::catalog::{TableDdl, TableDdlItem};

use super::strip_asc_desc;
use crate::model::{ColumnInfo, ForeignKey, IndexStat, SnapshotDraft as Snapshot, TableStat};

pub fn snapshot_table_ddls_for(snapshot: &Snapshot, engine: crate::EngineAccess) -> Vec<TableDdl> {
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

fn table_ddl_refs(
    engine: crate::EngineAccess,
    table: &TableStat,
    columns: &[&ColumnInfo],
    indexes: &[&IndexStat],
    outgoing_foreign_keys: &[&ForeignKey],
) -> TableDdl {
    let spec = engine.profile();
    let native = crate::native_spec(engine.resolved());
    let original_sql = table.definition.as_deref().map(|d| format!("{};", d.trim_end().trim_end_matches(';')));
    let has_original = table.definition.is_some();
    let single = |item: TableDdlItem| TableDdl::from_items(&table.schema, &table.name, has_original, vec![item]);

    if let Some(missing) = native.table_ddl_captured_only() {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(sql)),
            None => single(TableDdlItem::note(missing)),
        };
    }
    if matches!(table.kind.as_deref(), Some("hypertable" | "timescale-unresolved")) {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.timescale")));
    }
    if table.is_virtual() {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(sql)),
            None => single(TableDdlItem::note(crate::message!("ui.schema_model.virtual_missing"))),
        };
    }
    if spec.requires_docdb_sharding_for_index_catalog()
        && table.storage.as_ref().and_then(|s| s.docdb.as_ref()).is_none()
    {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(sql)),
            None => single(TableDdlItem::note(crate::message!("ui.schema_model.docdb_missing"))),
        };
    }
    if original_sql.is_none()
        && columns
            .iter()
            .any(|c| c.generated && spec.table_ddl_generated_column_clauses("NOT NULL", c.default.as_deref()).is_none())
    {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.generated_missing")));
    }

    let q = |n: &str| spec.grammar().quote_strict(n);
    let qualified_table = format!("{}.{}", q(&table.schema), q(&table.name));

    let pk = indexes.iter().copied().find(|i| i.is_primary_key);
    if spec.requires_docdb_sharding_for_index_catalog()
        && original_sql.is_none()
        && let Some(pk) = pk
        && pk.docdb.is_none()
    {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.primary_key_sharding_missing")));
    }

    let create_table = match original_sql {
        Some(sql) => sql,
        None => {
            let mut lines: Vec<String> = columns
                .iter()
                .map(|c| {
                    let mut parts = vec![format!("  {} {}", q(&c.name), c.data_type)];
                    let nullability = if c.nullable { "NULL" } else { "NOT NULL" };
                    if c.generated
                        && let Some(clauses) =
                            spec.table_ddl_generated_column_clauses(nullability, c.default.as_deref())
                    {
                        parts.extend(clauses);
                    } else {
                        parts.push(nullability.into());
                        if let Some(def) = c.default.as_deref().filter(|_| !c.generated) {
                            parts.push(format!("DEFAULT {def}"));
                        }
                    }
                    parts.join(" ")
                })
                .collect();

            if let Some(pk) = pk {
                let keys = native.table_ddl_primary_key_columns(pk, &q);
                lines.push(format!("  CONSTRAINT {} PRIMARY KEY ({keys})", q(&pk.name)));
            }

            for fk in outgoing_foreign_keys {
                let cols = fk.columns.iter().map(|c| q(c)).collect::<Vec<_>>().join(", ");
                let refs = fk.ref_columns.iter().map(|c| q(c)).collect::<Vec<_>>().join(", ");
                lines.push(format!(
                    "  CONSTRAINT {} FOREIGN KEY ({cols}) REFERENCES {}.{} ({refs})",
                    q(&fk.name),
                    q(&fk.ref_schema),
                    q(&fk.ref_table)
                ));
            }

            let distribution = native.table_ddl_table_suffix(table);

            format!("CREATE TABLE {qualified_table} (\n{}\n){distribution};", lines.join(",\n"))
        }
    };

    let mut items = Vec::new();
    if let Some(note) = native.table_ddl_leading_note(table) {
        items.push(TableDdlItem::note(note));
    }
    items.push(TableDdlItem::sql(create_table));

    for idx in indexes.iter().copied().filter(|i| {
        !i.is_primary_key && (!native.table_ddl_skips_undefined_secondary_indexes() || i.definition.is_some())
    }) {
        if let Some(def) = idx.definition.as_deref()
            && def.len() >= 7
            && def[..7].eq_ignore_ascii_case("CREATE ")
        {
            items.push(TableDdlItem::sql(format!("{};", def.trim_end().trim_end_matches(';'))));
            continue;
        }
        let Some(kind) = spec
            .table_ddl_index_clustering_keyword(idx.is_clustered)
            .filter(|_| !spec.requires_native_index_definition())
        else {
            items.push(TableDdlItem::note(crate::message!(
                "ui.schema_model.index_definition_missing",
                index = q(&idx.name)
            )));
            continue;
        };
        let keys: Vec<String> = idx
            .columns
            .iter()
            .map(|c| {
                let (name, desc) = strip_asc_desc(c);
                format!("{}{}", q(name), if desc { " DESC" } else { "" })
            })
            .collect();
        let unique = if idx.is_unique { "UNIQUE " } else { "" };
        let include = if idx.include.is_empty() {
            String::new()
        } else {
            format!(" INCLUDE ({})", idx.include.iter().map(|c| q(c)).collect::<Vec<_>>().join(", "))
        };
        let filter = idx.filter.as_deref().map_or_else(String::new, |f| format!(" WHERE {f}"));
        items.push(TableDdlItem::sql(format!(
            "CREATE {unique}{kind}INDEX {} ON {qualified_table} ({}){include}{filter};",
            q(&idx.name),
            keys.join(", ")
        )));
    }

    TableDdl::from_items(&table.schema, &table.name, has_original, items)
}

#[cfg(test)]
#[path = "tests/catalog_ddls.rs"]
mod catalog_tests;
