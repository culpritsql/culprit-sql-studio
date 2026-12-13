//! Captured and reconstructed table definitions from snapshot catalogs.

pub use crate::catalog::{TableDdl, TableDdlItem};

use super::grammar::strip_asc_desc;
use crate::{
    AdviceIdentifierQuote::Strict,
    AdviceSql, AdviceSqlBuilder, AdviceSyntax, Profile, SuggestedSql, TableDdlSyntax,
    catalog::{CatalogDdl, ColumnInfo, ForeignKey, IndexStat, PrimaryKeyDdl, TableDdlSource, TableStat},
    i18n::Message,
};

/// Borrow the original catalog records, keeping the primary key separate from indexes emitted after the table.
pub struct TableDefinition<'a, Storage> {
    pub table: &'a TableStat<Storage>,
    pub columns: &'a [&'a ColumnInfo],
    pub primary_key: Option<&'a IndexStat>,
    pub outgoing_foreign_keys: &'a [&'a ForeignKey],
}

impl<'a, Storage> TableDefinition<'a, Storage> {
    pub fn render(
        self,
        spec: &Profile,
        source: TableDdlSource,
        indexes: impl Iterator<Item = &'a IndexStat>,
    ) -> TableDdl {
        let table = self.table;
        let original = table
            .definition
            .as_deref()
            .map(|sql| SuggestedSql::engine_statement(format!("{};", sql.trim_end().trim_end_matches(';'))));
        let finish = |items| TableDdl::from_items(&table.schema, &table.name, table.definition.is_some(), items);
        let note = |reason| finish(vec![TableDdlItem::note(reason)]);
        let rules = match source {
            TableDdlSource::CapturedOnly(missing) => {
                return match original {
                    Some(sql) => finish(vec![TableDdlItem::sql(sql)]),
                    None => note(missing),
                };
            }
            TableDdlSource::Unavailable(reason) => return note(reason),
            TableDdlSource::Catalog(rules) => rules,
        };
        let CatalogDdl { leading_note, primary_key, suffix, missing_generated, captured_indexes_only } = rules;
        let create = match original {
            Some(original) => original,
            None => match self.reconstruct(spec, primary_key, suffix, missing_generated) {
                Ok(create) => create,
                Err(missing) => return note(missing),
            },
        };
        let mut items = Vec::new();
        if let Some(note) = leading_note {
            items.push(TableDdlItem::note(note));
        }
        items.push(TableDdlItem::sql(create));
        items.extend(
            indexes
                .filter(|index| !index.is_primary_key && (!captured_indexes_only || index.definition.is_some()))
                .map(|index| self.secondary_index(spec, index)),
        );
        finish(items)
    }

    fn reconstruct(
        &self,
        spec: &Profile,
        primary_key: PrimaryKeyDdl,
        suffix: Option<AdviceSql>,
        missing_generated: crate::TextSpec,
    ) -> Result<SuggestedSql, Message> {
        let table = self.table;
        let grammar = spec.grammar();
        let syntax = spec.dialect().advice_syntax();
        let (Some(syntax), Some(ddl)) = (syntax, syntax.and_then(|s| s.ddl)) else {
            return Err(if self.columns.iter().any(|column| column.generated) {
                missing_generated.to_message()
            } else {
                crate::message!("common.error.database.unavailable")
            });
        };
        let mut b = AdviceSql::builder();
        b.fragment(ddl.create_table)
            .qualified_relation(&[&table.schema, &table.name], syntax, grammar, spec.plan.plan_ident_keep_parts, Strict)
            .fragment(ddl.open_body);
        let mut body = TableBody { spec, syntax, ddl, sql: &mut b, has_items: false };
        for column in self.columns {
            body.column(column, missing_generated)?;
        }
        if let Some(key) = self.primary_key {
            body.primary_key(key, primary_key)?;
        }
        for reference in self.outgoing_foreign_keys {
            body.foreign_key(reference);
        }
        b.fragment(ddl.close_body);
        if let Some(suffix) = suffix {
            b.push_advice(suffix);
        }
        b.fragment(syntax.semicolon);
        Ok(SuggestedSql::advice(b.build()))
    }

    fn secondary_index(&self, spec: &Profile, idx: &IndexStat) -> TableDdlItem {
        let table = self.table;
        let grammar = spec.grammar();
        let q = |n: &str| grammar.quote_strict(n).unwrap_or_else(|_| "…".to_owned());
        let syntax = spec.dialect().advice_syntax();
        let ddl = syntax.and_then(|s| s.ddl);
        if let Some(def) = idx.definition.as_deref()
            && def.get(.."CREATE ".len()).is_some_and(|prefix| prefix.eq_ignore_ascii_case("CREATE "))
        {
            return TableDdlItem::sql(SuggestedSql::engine_statement(format!(
                "{};",
                def.trim_end().trim_end_matches(';')
            )));
        }
        let (Some(syntax), Some(ddl)) = (syntax.filter(|_| !spec.requires_native_index_definition()), ddl) else {
            return TableDdlItem::note(crate::message!(
                "ui.schema_model.index_definition_missing",
                index = q(&idx.name)
            ));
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
            .schema_object(&idx.name, Strict)
            .fragment(ddl.on_kw)
            .qualified_relation(&[&table.schema, &table.name], syntax, grammar, spec.plan.plan_ident_keep_parts, Strict)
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
            identifiers(&mut b, syntax, idx.include.iter().map(String::as_str));
            b.fragment(syntax.close_paren);
        }
        if let Some(filter) = idx.filter.as_deref() {
            b.fragment(ddl.where_kw).expression(filter);
        }
        b.fragment(syntax.semicolon);
        TableDdlItem::sql(SuggestedSql::advice(b.build()))
    }
}

/// The separator belongs to the table body, even when the first available item is a constraint.
struct TableBody<'a> {
    spec: &'a Profile,
    syntax: &'a AdviceSyntax,
    ddl: &'a TableDdlSyntax,
    sql: &'a mut AdviceSqlBuilder,
    has_items: bool,
}

impl TableBody<'_> {
    fn next_item(&mut self) {
        if self.has_items {
            self.sql.fragment(self.ddl.col_sep);
        }
        self.has_items = true;
    }

    fn column(&mut self, column: &ColumnInfo, missing_generated: crate::TextSpec) -> Result<(), Message> {
        self.next_item();
        self.sql
            .fragment(self.ddl.col_indent)
            .schema_object(&column.name, Strict)
            .fragment(self.syntax.space)
            .expression(&column.data_type)
            .fragment(self.syntax.space);
        if column.generated {
            let clauses = self
                .spec
                .table_ddl_generated_column_clauses(column.nullable, column.default.as_deref())
                .ok_or_else(|| missing_generated.to_message())?;
            self.sql.push_advice(clauses);
        } else {
            self.sql.fragment(if column.nullable { self.ddl.null_kw } else { self.ddl.not_null });
            if let Some(default) = column.default.as_deref() {
                self.sql.fragment(self.ddl.default_kw).expression(default);
            }
        }
        Ok(())
    }

    fn primary_key(&mut self, key: &IndexStat, definition: PrimaryKeyDdl) -> Result<(), Message> {
        self.next_item();
        self.sql.fragment(self.ddl.constraint_kw).schema_object(&key.name, Strict).fragment(self.ddl.primary_key_open);
        match definition {
            PrimaryKeyDdl::Columns => {
                identifiers(self.sql, self.syntax, key.columns.iter().map(|column| strip_asc_desc(column).0))
            }
            PrimaryKeyDdl::Native(keys) => {
                self.sql.push_advice(keys);
            }
            PrimaryKeyDdl::Unavailable(reason) => return Err(reason),
        }
        self.sql.fragment(self.syntax.close_paren);
        Ok(())
    }

    fn foreign_key(&mut self, key: &ForeignKey) {
        self.next_item();
        self.sql.fragment(self.ddl.constraint_kw).schema_object(&key.name, Strict).fragment(self.ddl.foreign_key_open);
        identifiers(self.sql, self.syntax, key.columns.iter().map(String::as_str));
        self.sql
            .fragment(self.ddl.references_kw)
            .qualified_relation(
                &[&key.ref_schema, &key.ref_table],
                self.syntax,
                self.spec.grammar(),
                self.spec.plan.plan_ident_keep_parts,
                Strict,
            )
            .fragment(self.syntax.space_open_paren);
        identifiers(self.sql, self.syntax, key.ref_columns.iter().map(String::as_str));
        self.sql.fragment(self.syntax.close_paren);
    }
}

fn identifiers<'a>(sql: &mut AdviceSqlBuilder, syntax: &AdviceSyntax, names: impl Iterator<Item = &'a str>) {
    for (position, name) in names.enumerate() {
        if position != 0 {
            sql.fragment(syntax.comma_space);
        }
        sql.schema_object(name, Strict);
    }
}
