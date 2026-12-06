//! YugabyteDB YSQL recorded-statement ownership checks over `pg_stat_statements` and `gv$pg_stat_statements`.
use culprit_model::{Profile, Result};
use culprit_pgwire_host::rows::quote_ident_for;
use culprit_pgwire_host::{QueryRead, trust::own_statement_sql};

/// Generation-independent statement ownership using the authenticated role's own YSQL statistics row.
pub(crate) async fn own_ysql_text_from(
    reader: &mut impl QueryRead,
    query_id: &str,
    cluster: bool,
    profile: &Profile,
) -> Result<Option<String>> {
    let Ok(id) = query_id.trim().parse::<i64>() else {
        return Ok(None);
    };
    let relation = if cluster {
        "pg_catalog.\"gv$pg_stat_statements\"".to_string()
    } else {
        let rows = reader
            .query(
                "SELECT n.nspname::text AS schema FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pg_stat_statements'",
                2,
            )
            .await?;
        let Some(schema) = rows.first().and_then(|row| row.text("schema")) else {
            return Ok(None);
        };
        format!("{}.pg_stat_statements", quote_ident_for(profile, &schema))
    };
    Ok(reader.query(&own_statement_sql(&relation, &id.to_string()), 1).await?.first().and_then(|row| row.text("query")))
}

pub(crate) fn withheld(owners: &[String]) -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.postgres.plans.withheld", owners = owners.join(", ")))
        .with_hint(message!("provider.postgres.plans.monitoring_login"))
}

pub(crate) fn not_its_own() -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.postgres.plans.not_its_own"))
        .with_hint(message!("provider.postgres.plans.monitoring_login"))
}
