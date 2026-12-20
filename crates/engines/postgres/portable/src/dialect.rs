//! Pure PostgreSQL SQL dialect and own reserved identifier vocabulary.

use culprit_model::dialect::{Dialect, IndexKeys, NewIndex, included, unique};
use culprit_postgres_family_portable as family;

// PostgreSQL 15–18, Appendix C, PostgreSQL column (union across supported majors).
// https://www.postgresql.org/docs/18/sql-keywords-appendix.html
pub const RESERVED_IDENTIFIERS: &[&str] = &[
    "all",
    "analyse",
    "analyze",
    "and",
    "any",
    "array",
    "as",
    "asc",
    "asymmetric",
    "authorization",
    "binary",
    "both",
    "case",
    "cast",
    "check",
    "collate",
    "collation",
    "column",
    "concurrently",
    "constraint",
    "create",
    "cross",
    "current_catalog",
    "current_date",
    "current_role",
    "current_schema",
    "current_time",
    "current_timestamp",
    "current_user",
    "default",
    "deferrable",
    "desc",
    "distinct",
    "do",
    "else",
    "end",
    "except",
    "false",
    "fetch",
    "for",
    "foreign",
    "freeze",
    "from",
    "full",
    "grant",
    "group",
    "having",
    "ilike",
    "in",
    "initially",
    "inner",
    "intersect",
    "into",
    "is",
    "isnull",
    "join",
    "lateral",
    "leading",
    "left",
    "like",
    "limit",
    "localtime",
    "localtimestamp",
    "natural",
    "not",
    "notnull",
    "null",
    "offset",
    "on",
    "only",
    "or",
    "order",
    "outer",
    "overlaps",
    "placing",
    "primary",
    "references",
    "returning",
    "right",
    "select",
    "session_user",
    "similar",
    "some",
    "symmetric",
    "system_user",
    "table",
    "tablesample",
    "then",
    "to",
    "trailing",
    "true",
    "union",
    "unique",
    "user",
    "using",
    "variadic",
    "verbose",
    "when",
    "where",
    "window",
    "with",
];

pub struct Postgres;

impl Dialect for Postgres {
    fn online_index_ddl(&self) -> culprit_model::OnlineIndexDdlKind {
        culprit_model::OnlineIndexDdlKind::Concurrently
    }

    fn quote(&self, ident: &str) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
        family::quote(ident, RESERVED_IDENTIFIERS)
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        let name = self.quote(index.name).ok()?;
        let keys = key_source.render(self, index, false).ok()?;
        let mut sql = format!("CREATE {}INDEX CONCURRENTLY {name}\n    ON {} ({keys})", unique(index), index.target);
        let include = included(self, index).ok()?;
        if !include.is_empty() {
            sql.push_str(&format!("\n    INCLUDE ({})", include.join(", ")));
        }
        if let Some(filter) = index.filter {
            sql.push_str(&format!("\n    WHERE {filter}"));
        }
        sql.push(';');
        Some(sql)
    }

    fn drop_index(&self, schema: &str, _table: &str, index: &str) -> String {
        match self.qualified(&[schema, index]) {
            Ok(name) => format!("DROP INDEX CONCURRENTLY {name};"),
            Err(_) => String::new(),
        }
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE {target};"))
    }

    fn end_session(&self, session: &str) -> Option<String> {
        Some(format!("SELECT pg_terminate_backend({session});"))
    }

    fn create_index_advice(&self, index: &culprit_model::NewIndexSpec<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments::{self as frag, family as fam};
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(fam::CREATE_KW);
        if index.unique {
            b.fragment(fam::UNIQUE_KW);
        }
        b.fragment(frag::INDEX_CONCURRENTLY)
            .schema_object(index.name, EngineQuote)
            .fragment(fam::ON_NEWLINE)
            .relation(
                index.target,
                &frag::ADVICE_SYNTAX,
                &crate::profile::GRAMMAR,
                crate::PLAN_POLICY.plan.plan_ident_keep_parts,
                EngineQuote,
            )
            .fragment(fam::SPACE_OPEN_PAREN)
            .index_keys(index.keys, false, &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(fam::CLOSE_PAREN)
            .index_include(index.keys, index.include, &frag::ADVICE_SYNTAX, EngineQuote);
        if let Some(filter) = index.filter {
            b.fragment(fam::WHERE_NEWLINE).expression(filter);
        }
        b.fragment(fam::SEMICOLON);
        Some(b.build())
    }

    fn drop_index_advice(&self, schema: &str, _table: &str, index: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments::{self as frag, family as fam};
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::DROP_INDEX_CONCURRENTLY)
            .qualified_relation(
                &[schema, index],
                &frag::ADVICE_SYNTAX,
                &crate::profile::GRAMMAR,
                crate::PLAN_POLICY.plan.plan_ident_keep_parts,
                EngineQuote,
            )
            .fragment(fam::SEMICOLON);
        Some(b.build())
    }

    fn refresh_statistics_advice(&self, target: culprit_model::AdviceRelation<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments::{self as frag, family as fam};
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(fam::ANALYZE)
            .relation(
                target,
                &frag::ADVICE_SYNTAX,
                &crate::profile::GRAMMAR,
                crate::PLAN_POLICY.plan.plan_ident_keep_parts,
                EngineQuote,
            )
            .fragment(fam::SEMICOLON);
        Some(b.build())
    }

    fn end_session_advice(&self, session: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::UnquotedDigits, AdviceSql, SensitiveKind};
        let mut b = AdviceSql::builder();
        b.fragment(frag::TERMINATE_BACKEND_OPEN)
            .sensitive(SensitiveKind::SessionId, session, UnquotedDigits)
            .fragment(frag::CLOSE_PAREN_SEMI);
        Some(b.build())
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        crate::advice_fragments::ADVICE_FRAGMENTS
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        Some(&crate::advice_fragments::ADVICE_SYNTAX)
    }
}
