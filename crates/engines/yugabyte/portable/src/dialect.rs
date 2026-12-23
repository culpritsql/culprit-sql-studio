//! Pure YugabyteDB SQL dialect and own reserved identifier vocabulary.

use crate::profile::session_target;
use culprit_model::dialect::{Dialect, NewIndex};
use culprit_postgres_family_portable as family;

// YSQL documents the base keywords and the NONCONCURRENTLY index-build modifier separately.
// https://docs.yugabyte.com/stable/api/ysql/keywords/
// https://docs.yugabyte.com/stable/api/ysql/the-sql-language/statements/ddl_create_index/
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
    "nonconcurrently",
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

pub struct Yugabyte;

impl Dialect for Yugabyte {
    fn quote(&self, name: &str) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
        family::quote(name, RESERVED_IDENTIFIERS)
    }
    fn create_index_with_keys(&self, index: &NewIndex) -> Option<String> {
        // A bare first key defaults to HASH outside enhanced compatibility mode, and cannot serve a range filter.
        let keys = index.keys.iter().map(|key| format!("{key} ASC")).collect::<Vec<_>>().join(", ");
        let name = self.quote(index.name).ok()?;
        Some(format!("CREATE INDEX {name}\n    ON {} ({keys});", index.target))
    }
    fn create_index_advice(&self, index: &culprit_model::NewIndexSpec<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments::{self as frag, family as fam};
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(fam::CREATE_KW);
        if index.unique {
            b.fragment(fam::UNIQUE_KW);
        }
        b.fragment(fam::INDEX_KW)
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
            .index_keys(index.keys, true, &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(fam::CLOSE_PAREN)
            .index_include(index.keys, index.include, &frag::ADVICE_SYNTAX, EngineQuote);
        if let Some(filter) = index.filter {
            b.fragment(fam::WHERE_NEWLINE).expression(filter);
        }
        b.fragment(fam::SEMICOLON);
        Some(b.build())
    }

    fn drop_index_advice(&self, schema: &str, _: &str, name: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments::{self as frag, family as fam};
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(fam::DROP_INDEX)
            .qualified_relation(
                &[schema, name],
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
        use crate::advice_fragments::{self as frag, family as fam};
        use culprit_model::{AdviceIdentifierQuote, AdviceLiteralStyle, AdviceSql, SensitiveKind};
        let (node, pid, started) = session_target(session).ok()?;
        let mut b = AdviceSql::builder();
        b.fragment(frag::TERMINATE_SESSION_PREFIX)
            .sensitive(SensitiveKind::SessionId, pid.to_string(), AdviceIdentifierQuote::UnquotedDigits)
            .fragment(frag::TERMINATE_SESSION_MID)
            .shown_value(started, AdviceLiteralStyle::String)
            .fragment(frag::TERMINATE_SESSION_NODE)
            .sensitive(SensitiveKind::Node, node, AdviceIdentifierQuote::StringLiteral)
            .fragment(fam::SEMICOLON);
        Some(b.build())
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        crate::advice_fragments::ADVICE_FRAGMENTS
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        Some(&crate::advice_fragments::ADVICE_SYNTAX)
    }
}

#[cfg(test)]
mod tests;
