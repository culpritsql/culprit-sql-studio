//! Captured and reconstructed table definitions from snapshot catalogs.

pub use crate::catalog::{TableDdl, TableDdlItem};

use super::grammar::strip_asc_desc;
use crate::{
    AdviceIdentifierQuote::Strict,
    AdviceSql, AdviceSqlBuilder, Profile, SuggestedSql,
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

    fn primary_key_columns(&self, pk_index_position: usize, syntax: &crate::AdviceSyntax, out: &mut AdviceSqlBuilder);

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
            .any(|c| c.generated && spec.table_ddl_generated_column_clauses(false, c.default.as_deref()).is_none())
    {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.generated_missing")));
    }

    let grammar = spec.grammar();
    let q = |n: &str| grammar.quote_strict(n).unwrap_or_else(|_| "…".to_owned());

    let pk = indexes.iter().enumerate().find(|(_, i)| i.is_primary_key);
    if spec.requires_sharding_for_index_catalog()
        && original_sql.is_none()
        && let Some((_, pk)) = pk
        && !pk.has_sharding
    {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.primary_key_sharding_missing")));
    }

    let syntax = spec.dialect().advice_syntax();
    let ddl = syntax.and_then(|s| s.ddl);

    let create_table = match original_sql {
        Some(sql) => SuggestedSql::engine_statement(sql),
        None => {
            let (Some(syntax), Some(ddl)) = (syntax, ddl) else {
                return single(TableDdlItem::note(crate::message!("ui.schema_model.generated_missing")));
            };
            let mut b = AdviceSql::builder();
            b.fragment(ddl.create_table)
                .qualified_relation(
                    &[table.schema, table.name],
                    syntax,
                    grammar,
                    spec.plan.plan_ident_keep_parts,
                    Strict,
                )
                .fragment(ddl.open_body);
            let mut line_count = 0usize;
            for c in columns {
                if line_count > 0 {
                    b.fragment(ddl.col_sep);
                }
                line_count += 1;
                b.fragment(ddl.col_indent)
                    .schema_object(&c.name, Strict)
                    .fragment(syntax.space)
                    .expression(&c.data_type)
                    .fragment(syntax.space);
                if c.generated
                    && let Some(clauses) = spec.table_ddl_generated_column_clauses(c.nullable, c.default.as_deref())
                {
                    b.push_advice(clauses);
                } else {
                    b.fragment(if c.nullable { ddl.null_kw } else { ddl.not_null });
                    if let Some(def) = c.default.as_deref().filter(|_| !c.generated) {
                        b.fragment(ddl.default_kw).expression(def);
                    }
                }
            }

            if let Some((pk_pos, pk)) = pk {
                if line_count > 0 {
                    b.fragment(ddl.col_sep);
                }
                line_count += 1;
                b.fragment(ddl.constraint_kw).schema_object(pk.name, Strict).fragment(ddl.primary_key_open);
                hooks.primary_key_columns(pk_pos, syntax, &mut b);
                b.fragment(syntax.close_paren);
            }

            for fk in outgoing_foreign_keys {
                if line_count > 0 {
                    b.fragment(ddl.col_sep);
                }
                line_count += 1;
                b.fragment(ddl.constraint_kw).schema_object(&fk.name, Strict).fragment(ddl.foreign_key_open);
                for (i, col) in fk.columns.iter().enumerate() {
                    if i > 0 {
                        b.fragment(syntax.comma_space);
                    }
                    b.schema_object(col, Strict);
                }
                b.fragment(ddl.references_kw)
                    .qualified_relation(
                        &[&fk.ref_schema, &fk.ref_table],
                        syntax,
                        grammar,
                        spec.plan.plan_ident_keep_parts,
                        Strict,
                    )
                    .fragment(syntax.space_open_paren);
                for (i, col) in fk.ref_columns.iter().enumerate() {
                    if i > 0 {
                        b.fragment(syntax.comma_space);
                    }
                    b.schema_object(col, Strict);
                }
                b.fragment(syntax.close_paren);
            }

            b.fragment(ddl.close_body);
            hooks.table_suffix(&mut b);
            b.fragment(syntax.semicolon);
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
            && def.get(.."CREATE ".len()).is_some_and(|prefix| prefix.eq_ignore_ascii_case("CREATE "))
        {
            items.push(TableDdlItem::sql(SuggestedSql::engine_statement(format!(
                "{};",
                def.trim_end().trim_end_matches(';')
            ))));
            continue;
        }
        let (Some(syntax), Some(ddl)) = (syntax.filter(|_| !spec.requires_native_index_definition()), ddl) else {
            items.push(TableDdlItem::note(crate::message!(
                "ui.schema_model.index_definition_missing",
                index = q(idx.name)
            )));
            continue;
        };
        let clustering = ddl.clustering_keywords[usize::from(idx.is_clustered)];
        let mut b = AdviceSql::builder();
        b.fragment(ddl.create_kw);
        if idx.is_unique {
            b.fragment(ddl.unique_kw);
        }
        if let Some(kind) = clustering {
            b.fragment(kind);
        }
        b.fragment(ddl.index_kw)
            .schema_object(idx.name, Strict)
            .fragment(ddl.on_kw)
            .qualified_relation(&[table.schema, table.name], syntax, grammar, spec.plan.plan_ident_keep_parts, Strict)
            .fragment(syntax.space_open_paren);
        for (i, col) in idx.columns.iter().enumerate() {
            if i > 0 {
                b.fragment(syntax.comma_space);
            }
            let (name, desc) = strip_asc_desc(col);
            b.schema_object(name, Strict);
            if desc {
                b.fragment(syntax.desc);
            }
        }
        b.fragment(syntax.close_paren);
        if !idx.include.is_empty() {
            b.fragment(ddl.include_open);
            for (i, col) in idx.include.iter().enumerate() {
                if i > 0 {
                    b.fragment(syntax.comma_space);
                }
                b.schema_object(col, Strict);
            }
            b.fragment(syntax.close_paren);
        }
        if let Some(filter) = idx.filter {
            b.fragment(ddl.where_kw).expression(filter);
        }
        b.fragment(syntax.semicolon);
        items.push(TableDdlItem::sql(SuggestedSql::advice(b.build())));
    }

    TableDdl::from_items(table.schema, table.name, has_original, items)
}
