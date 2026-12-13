//! YugabyteDB YSQL recorded-statement ownership checks over `pg_stat_statements` and `gv$pg_stat_statements`.
use crate::statements::{STATEMENT_EXTENSION_SCHEMA_SQL, own_statement_sql, statement_relation};
use culprit_model::{Profile, Result};
use culprit_protocol::{
    RecordedStatement,
    text_query::{ArrayParameter, NoticeRead, QueryRead, query_one},
};

/// The capability probe decides whether this backend reads cluster or local statement statistics.
pub async fn recorded(
    reader: &mut impl NoticeRead,
    statement: RecordedStatement<'_>,
    profile: &Profile,
) -> Result<String> {
    let probe = super::probe::read_from(reader).await?;
    resolve(reader, statement, probe.cluster, profile).await
}

/// A restricted login may plan the submitted statement. Elevated logins require an owned source entry.
pub async fn resolve(
    reader: &mut impl NoticeRead,
    statement: RecordedStatement<'_>,
    cluster: bool,
    profile: &Profile,
) -> Result<String> {
    if !crate::family::session::elevated(reader).await? {
        return Ok(statement.sql().into());
    }
    let id = statement.source_id().ok_or_else(not_its_own)?;
    if cluster {
        super::global::nodes_from(reader).await?;
    }
    own_ysql_text_from(reader, id, cluster, profile).await?.ok_or_else(not_its_own)
}

/// Generation-independent statement ownership using the authenticated role's own YSQL statistics row.
pub async fn own_ysql_text_from(
    reader: &mut impl QueryRead,
    query_id: &str,
    cluster: bool,
    profile: &Profile,
) -> Result<Option<String>> {
    let Ok(id) = query_id.trim().parse::<i64>() else {
        return Ok(None);
    };
    let relation = if cluster {
        statement_relation(true, None, profile)?
    } else {
        let schema = query_one(reader, STATEMENT_EXTENSION_SCHEMA_SQL).await?;
        let Some(schema) = schema.and_then(|row| row.text("schema")) else {
            return Ok(None);
        };
        statement_relation(false, Some(&schema), profile)?
    };
    let rows = reader.query_array_rows(&own_statement_sql(&relation), ArrayParameter::Signed(vec![id]), 1).await?;
    Ok(match rows.as_slice() {
        [row] => row.text("query").filter(|sql| !sql.trim().is_empty()),
        _ => None,
    })
}

pub use crate::family::session::{not_its_own, withheld};
