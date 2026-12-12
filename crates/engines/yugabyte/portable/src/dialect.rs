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
    fn quote(&self, name: &str) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
        family::quote(name, RESERVED_IDENTIFIERS)
    }
    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // A bare first key defaults to HASH outside enhanced compatibility mode, and cannot serve a range filter.
        let keys = key_source.render(self, index, true).ok()?;
        let name = self.quote(index.name).ok()?;
        let mut sql = format!("CREATE {}INDEX {name}\n    ON {} ({keys})", unique(index), index.target);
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
    fn drop_index(&self, schema: &str, _: &str, name: &str) -> String {
        match self.qualified(&[schema, name]) {
            Ok(name) => format!("DROP INDEX {name};"),
            Err(_) => String::new(),
        }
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
}
