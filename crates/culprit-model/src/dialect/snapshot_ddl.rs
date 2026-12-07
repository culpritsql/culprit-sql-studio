//! Captured and reconstructed table definitions from snapshot catalogs.

pub use crate::catalog::{TableDdl, TableDdlItem};

use super::grammar::strip_asc_desc;
use crate::{
    AdviceIdentifierQuote::Strict, AdviceSql, AdviceSqlBuilder, Profile, SuggestedSql,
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

    fn primary_key_columns(&self, pk_index_position: usize, out: &mut AdviceSqlBuilder);

    fn table_suffix(&self, _out: &mut AdviceSqlBuilder) {}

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
            Some(sql) => single(TableDdlItem::sql(SuggestedSql::engine_statement(sql))),
            None => single(TableDdlItem::note(missing)),
        };
    }
    if matches!(table.kind, Some("hypertable" | "timescale-unresolved")) {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.timescale")));
    }
    if table.is_virtual {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(SuggestedSql::engine_statement(sql))),
            None => single(TableDdlItem::note(crate::message!("ui.schema_model.virtual_missing"))),
        };
    }
    if spec.requires_sharding_for_index_catalog() && !table.has_sharding {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(SuggestedSql::engine_statement(sql))),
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

    let grammar = spec.grammar();
    let q = |n: &str| grammar.quote_strict(n);

    let pk = indexes.iter().enumerate().find(|(_, i)| i.is_primary_key);
    if spec.requires_sharding_for_index_catalog()
        && original_sql.is_none()
        && let Some((_, pk)) = pk
        && !pk.has_sharding
    {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.primary_key_sharding_missing")));
    }

    let create_table = match original_sql {
        Some(sql) => SuggestedSql::engine_statement(sql),
        None => {
            let mut b = AdviceSql::builder();
            b.text("CREATE TABLE ")
                .qualified_relation(&[table.schema, table.name], grammar, Strict)
                .text(" (\n");
            let mut line_count = 0usize;
            for c in columns {
                if line_count > 0 {
                    b.text(",\n");
                }
                line_count += 1;
                b.text("  ").schema_object(&c.name, Strict).text(" ").expression(&c.data_type).text(" ");
                let nullability = if c.nullable { "NULL" } else { "NOT NULL" };
                if c.generated
                    && let Some(clauses) = spec.table_ddl_generated_column_clauses(nullability, c.default.as_deref())
                {
                    b.push_advice(clauses);
                } else {
                    b.text(nullability);
                    if let Some(def) = c.default.as_deref().filter(|_| !c.generated) {
                        b.text(" DEFAULT ").expression(def);
                    }
                }
            }

            if let Some((pk_pos, pk)) = pk {
                if line_count > 0 {
                    b.text(",\n");
                }
                line_count += 1;
                b.text("  CONSTRAINT ").schema_object(pk.name, Strict).text(" PRIMARY KEY (");
                hooks.primary_key_columns(pk_pos, &mut b);
                b.text(")");
            }

            for fk in outgoing_foreign_keys {
                if line_count > 0 {
                    b.text(",\n");
                }
                line_count += 1;
                b.text("  CONSTRAINT ").schema_object(&fk.name, Strict).text(" FOREIGN KEY (");
                for (i, col) in fk.columns.iter().enumerate() {
                    if i > 0 {
                        b.text(", ");
                    }
                    b.schema_object(col, Strict);
                }
                b.text(") REFERENCES ")
                    .qualified_relation(&[&fk.ref_schema, &fk.ref_table], grammar, Strict)
                    .text(" (");
                for (i, col) in fk.ref_columns.iter().enumerate() {
                    if i > 0 {
                        b.text(", ");
                    }
                    b.schema_object(col, Strict);
                }
                b.text(")");
            }

            b.text("\n)");
            hooks.table_suffix(&mut b);
            b.text(";");
            SuggestedSql::advice(b.build())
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
            items.push(TableDdlItem::sql(SuggestedSql::engine_statement(format!(
                "{};",
                def.trim_end().trim_end_matches(';')
            ))));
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
        let mut b = AdviceSql::builder();
        b.text("CREATE ");
        if idx.is_unique {
            b.text("UNIQUE ");
        }
        b.text(kind)
            .text("INDEX ")
            .schema_object(idx.name, Strict)
            .text(" ON ")
            .qualified_relation(&[table.schema, table.name], grammar, Strict)
            .text(" (");
        for (i, col) in idx.columns.iter().enumerate() {
            if i > 0 {
                b.text(", ");
            }
            let (name, desc) = strip_asc_desc(col);
            b.schema_object(name, Strict);
            if desc {
                b.text(" DESC");
            }
        }
        b.text(")");
        if !idx.include.is_empty() {
            b.text(" INCLUDE (");
            for (i, col) in idx.include.iter().enumerate() {
                if i > 0 {
                    b.text(", ");
                }
                b.schema_object(col, Strict);
            }
            b.text(")");
        }
        if let Some(filter) = idx.filter {
            b.text(" WHERE ").expression(filter);
        }
        b.text(";");
        items.push(TableDdlItem::sql(SuggestedSql::advice(b.build())));
    }

    TableDdl::from_items(table.schema, table.name, has_original, items)
}
