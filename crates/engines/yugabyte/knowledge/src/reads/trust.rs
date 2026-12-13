//! YugabyteDB YSQL recorded-statement ownership checks over `pg_stat_statements` and `gv$pg_stat_statements`.
use crate::statements::{STATEMENT_EXTENSION_SCHEMA_SQL, own_statement_sql, statement_relation};
use culprit_model::{Profile, Result};
use culprit_protocol::text_query::{ArrayParameter, QueryRead};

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
        let rows = reader.query(STATEMENT_EXTENSION_SCHEMA_SQL, 2).await?;
        let Some(schema) = rows.first().and_then(|row| row.text("schema")) else {
            return Ok(None);
        };
        statement_relation(false, Some(&schema), profile)?
    };
    Ok(reader
        .query_array_rows(&own_statement_sql(&relation), ArrayParameter::Signed(vec![id]), 1)
        .await?
        .first()
        .and_then(|row| row.text("query")))
}

pub fn withheld(owners: &[String]) -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.pgwire.plans.withheld", owners = owners.join(", ")))
        .with_hint(message!("provider.pgwire.plans.monitoring_login"))
}

pub fn not_its_own() -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.pgwire.plans.not_its_own"))
        .with_hint(message!("provider.pgwire.plans.monitoring_login"))
}
