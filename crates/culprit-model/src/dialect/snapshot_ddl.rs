//! Captured and reconstructed table definitions from snapshot catalogs.

pub use crate::catalog::{TableDdl, TableDdlItem};

use super::grammar::strip_asc_desc;
use crate::{
    Profile,
    catalog::{ColumnInfo, ForeignKey},
    i18n::Message,
};

pub struct TableDdlTarget<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    pub kind: Option<&'a str>,
    pub definition: Option<&'a str>,
    pub is_virtual: bool,
    pub has_sharding: bool,
}

pub struct TableDdlIndex<'a> {
    pub name: &'a str,
    pub columns: &'a [String],
    pub include: &'a [String],
    pub filter: Option<&'a str>,
    pub definition: Option<&'a str>,
    pub is_primary_key: bool,
    pub is_unique: bool,
    pub is_clustered: bool,
    pub has_sharding: bool,
}

/// Engine-specific DDL hooks supplied by the caller without coupling `culprit-model` to any engine.
pub trait TableDdlHooks {
    fn captured_only(&self) -> Option<Message> {
        None
    }

    fn primary_key_columns(&self, pk_index_position: usize, quote: &dyn Fn(&str) -> String) -> String;

    fn table_suffix(&self) -> String {
        String::new()
    }

    fn leading_note(&self) -> Option<Message> {
        None
    }

    fn skips_undefined_secondary_indexes(&self) -> bool {
        false
    }
}

pub fn table_ddl_for(
    spec: &Profile,
    table: &TableDdlTarget<'_>,
    columns: &[&ColumnInfo],
    indexes: &[TableDdlIndex<'_>],
    outgoing_foreign_keys: &[&ForeignKey],
    hooks: &dyn TableDdlHooks,
) -> TableDdl {
    let original_sql = table.definition.map(|d| format!("{};", d.trim_end().trim_end_matches(';')));
    let has_original = table.definition.is_some();
    let single = |item: TableDdlItem| TableDdl::from_items(table.schema, table.name, has_original, vec![item]);

    if let Some(missing) = hooks.captured_only() {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(sql)),
            None => single(TableDdlItem::note(missing)),
        };
    }
    if matches!(table.kind, Some("hypertable" | "timescale-unresolved")) {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.timescale")));
    }
    if table.is_virtual {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(sql)),
            None => single(TableDdlItem::note(crate::message!("ui.schema_model.virtual_missing"))),
        };
    }
    if spec.requires_sharding_for_index_catalog() && !table.has_sharding {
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

    let q = |n: &str| spec.grammar().quote_strict(n).unwrap_or_else(|_| "…".to_owned());
    let qualified_table = format!("{}.{}", q(table.schema), q(table.name));

    let pk = indexes.iter().enumerate().find(|(_, i)| i.is_primary_key);
    if spec.requires_sharding_for_index_catalog()
        && original_sql.is_none()
        && let Some((_, pk)) = pk
        && !pk.has_sharding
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

            if let Some((pk_pos, pk)) = pk {
                let keys = hooks.primary_key_columns(pk_pos, &q);
                lines.push(format!("  CONSTRAINT {} PRIMARY KEY ({keys})", q(pk.name)));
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

            let distribution = hooks.table_suffix();

            format!("CREATE TABLE {qualified_table} (\n{}\n){distribution};", lines.join(",\n"))
        }
    };

    let mut items = Vec::new();
    if let Some(note) = hooks.leading_note() {
        items.push(TableDdlItem::note(note));
    }
    items.push(TableDdlItem::sql(create_table));

    for idx in indexes
        .iter()
        .filter(|i| !i.is_primary_key && (!hooks.skips_undefined_secondary_indexes() || i.definition.is_some()))
    {
        if let Some(def) = idx.definition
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
                index = q(idx.name)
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
        let filter = idx.filter.map_or_else(String::new, |f| format!(" WHERE {f}"));
        items.push(TableDdlItem::sql(format!(
            "CREATE {unique}{kind}INDEX {} ON {qualified_table} ({}){include}{filter};",
            q(idx.name),
            keys.join(", ")
        )));
    }

    TableDdl::from_items(table.schema, table.name, has_original, items)
}
