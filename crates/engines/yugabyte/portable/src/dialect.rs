//! Pure YugabyteDB SQL dialect and own reserved identifier vocabulary.

use crate::profile::session_target;
use culprit_model::dialect::{Dialect, IndexKeys, NewIndex, included, unique};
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
    fn quote(&self, name: &str) -> String {
        family::quote(name, RESERVED_IDENTIFIERS)
    }
    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // A bare first key defaults to HASH outside enhanced compatibility mode, and cannot serve a range filter.
        let keys = key_source.render(self, index, true);
        let mut sql =
            format!("CREATE {}INDEX {}\n    ON {} ({keys})", unique(index), self.quote(index.name), index.target);
        let include = included(self, index);
        if !include.is_empty() {
            sql.push_str(&format!("\n    INCLUDE ({})", include.join(", ")));
        }
        if let Some(filter) = index.filter {
            sql.push_str(&format!("\n    WHERE {filter}"));
        }
        sql.push(';');
        Some(sql)
    }
    fn drop_index(&self, schema: &str, _: &str, name: &str) -> String {
        format!("DROP INDEX {};", self.qualified(&[schema, name]))
    }
    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE {target};"))
    }
    fn end_session(&self, session: &str) -> Option<String> {
        let (node, pid, started) = session_target(session).ok()?;
        Some(format!(
            "SELECT pg_catalog.pg_terminate_backend(a.pid) FROM pg_catalog.pg_stat_activity a\nWHERE a.pid = {pid} AND a.datname = pg_catalog.current_database()\n  AND a.backend_type = 'client backend' AND a.pid <> pg_catalog.pg_backend_pid()\n  AND COALESCE(a.application_name, '') <> 'culprit' AND a.backend_start = '{}'::timestamptz\n  AND pg_catalog.replace(pg_catalog.yb_get_local_tserver_uuid()::text, '-', '') = '{}';",
            started.replace('\'', "''"),
            node
        ))
    }

    fn create_index_advice(&self, index: &culprit_model::NewIndexSpec<'_>) -> Option<culprit_model::AdviceSql> {
        use culprit_model::{AdviceIdentifierQuote::Engine, AdviceSql};
        let mut b = AdviceSql::builder();
        b.text("CREATE ");
        if index.unique {
            b.text("UNIQUE ");
        }
        b.text("INDEX ")
            .schema_object(index.name, Engine)
            .text("\n    ON ")
            .relation(index.target, &crate::profile::GRAMMAR, Engine)
            .text(" (")
            .index_keys(index.keys, true, Engine)
            .text(")")
            .index_include(index.keys, index.include, Engine);
        if let Some(filter) = index.filter {
            b.text("\n    WHERE ").expression(filter);
        }
        b.text(";");
        Some(b.build())
    }

    fn drop_index_advice(&self, schema: &str, _: &str, name: &str) -> Option<culprit_model::AdviceSql> {
        use culprit_model::{AdviceIdentifierQuote::Engine, AdviceSql};
        let mut b = AdviceSql::builder();
        b.text("DROP INDEX ").qualified_relation(&[schema, name], &crate::profile::GRAMMAR, Engine).text(";");
        Some(b.build())
    }

    fn refresh_statistics_advice(&self, target: culprit_model::AdviceRelation<'_>) -> Option<culprit_model::AdviceSql> {
        use culprit_model::{AdviceIdentifierQuote::Engine, AdviceSql};
        let mut b = AdviceSql::builder();
        b.text("ANALYZE ").relation(target, &crate::profile::GRAMMAR, Engine).text(";");
        Some(b.build())
    }

    fn end_session_advice(&self, session: &str) -> Option<culprit_model::AdviceSql> {
        use culprit_model::{AdviceIdentifierQuote, AdviceLiteralStyle, AdviceSql, SensitiveKind};
        let (node, pid, started) = session_target(session).ok()?;
        let mut b = AdviceSql::builder();
        b.text("SELECT pg_catalog.pg_terminate_backend(a.pid) FROM pg_catalog.pg_stat_activity a\nWHERE a.pid = ")
            .sensitive(SensitiveKind::SessionId, pid.to_string(), AdviceIdentifierQuote::UnquotedDigits)
            .text(" AND a.datname = pg_catalog.current_database()\n  AND a.backend_type = 'client backend' AND a.pid <> pg_catalog.pg_backend_pid()\n  AND COALESCE(a.application_name, '') <> 'culprit' AND a.backend_start = ")
            .value(started, AdviceLiteralStyle::String)
            .text("::timestamptz\n  AND pg_catalog.replace(pg_catalog.yb_get_local_tserver_uuid()::text, '-', '') = ")
            .sensitive(SensitiveKind::Node, node, AdviceIdentifierQuote::StringLiteral)
            .text(";");
        Some(b.build())
    }
}
