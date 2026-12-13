use culprit_model::{
    Profile, Result,
    limits::{MAX_RESULT_BYTES, MAX_RESULT_ROWS},
};
use culprit_pgwire::rows::{Row, SimpleQuery};
use culprit_protocol::CollectionStop;
use tokio_postgres::SimpleQueryMessage;

use crate::read::{NativeReadFailure, NativeResult};

pub async fn query(client: &impl SimpleQuery, sql: &str) -> Result<Vec<Row>> {
    checked_query(client, sql, culprit_model::limits::MAX_RESULT_ROWS).await
}

pub async fn checked_query(client: &impl SimpleQuery, sql: &str, limit: usize) -> Result<Vec<Row>> {
    let (rows, stopped) = bounded_rows(client, sql, limit).await.map_err(|failure| failure.error)?;
    if let Some(stopped) = stopped {
        return Err(stopped.error());
    }
    Ok(rows)
}

pub async fn checked_query_with_state(client: &impl SimpleQuery, sql: &str, limit: usize) -> NativeResult<Vec<Row>> {
    let (rows, stopped) = bounded_rows(client, sql, limit).await?;
    if let Some(stopped) = stopped {
        return Err(stopped.error().into());
    }
    Ok(rows)
}

/// Retain a bounded prefix of collector rows, draining completion and late errors after retention stops. The caller
/// must record partial coverage when truncated; dropping rows never establishes absence or a complete catalog.
pub async fn query_bounded(client: &impl SimpleQuery, sql: &str, limit: usize) -> Result<(Vec<Row>, bool)> {
    let (rows, stopped) = bounded_rows(client, sql, limit).await.map_err(|failure| failure.error)?;
    Ok((rows, stopped.is_some()))
}

async fn bounded_rows(
    client: &impl SimpleQuery,
    sql: &str,
    limit: usize,
) -> NativeResult<(Vec<Row>, Option<CollectionStop>)> {
    let stream = client.send(sql).await.map_err(NativeReadFailure::from)?;
    retain(stream, limit).await
}

async fn retain(
    stream: tokio_postgres::SimpleQueryStream,
    limit: usize,
) -> NativeResult<(Vec<Row>, Option<CollectionStop>)> {
    use futures_util::TryStreamExt;
    tokio::pin!(stream);
    let mut budget = culprit_protocol::ReadBudget::new(limit.min(MAX_RESULT_ROWS), MAX_RESULT_BYTES);
    let mut rows = Vec::new();
    let mut stopped = None;
    while let Some(message) = stream.try_next().await.map_err(NativeReadFailure::from)? {
        if let SimpleQueryMessage::Row(row) = message {
            if stopped.is_some() {
                continue;
            }
            let bytes = (0..row.len()).fold(0usize, |total, i| total.saturating_add(row.get(i).map_or(0, str::len)));
            if let Err(error) = budget.row_started().and_then(|_| budget.charge_values(bytes)) {
                stopped = Some(CollectionStop::from_error(&error));
                continue;
            }
            rows.push(culprit_pgwire::rows::from_native(row));
        }
    }
    Ok((rows, stopped))
}

pub async fn query_one(client: &impl SimpleQuery, sql: &str) -> Result<Option<Row>> {
    Ok(query(client, sql).await?.into_iter().next())
}

/// UTC ISO-8601 text for a timestamptz expression, matching the format other providers emit.
pub fn iso(expression: &str) -> String {
    format!("to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')")
}

pub fn quote_ident_for(profile: &Profile, name: &str) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
    if name.is_empty() { profile.grammar().quote_strict(name) } else { profile.dialect().quote(name) }
}

#[cfg(test)]
mod tests {
    use super::quote_ident_for;
    use crate::fixture as engine_ids;

    #[test]
    fn identifiers_quote_only_when_needed() {
        let roster = crate::fixture::roster();
        let postgres = crate::fixture::roster().require(&engine_ids::POSTGRES).unwrap().spec();
        let ysql = roster.require(&engine_ids::YUGABYTE).unwrap().spec();
        assert_eq!(quote_ident_for(postgres, ""), Err(culprit_model::dialect::EmptyIdentifier));
        assert_eq!(quote_ident_for(ysql, ""), Err(culprit_model::dialect::EmptyIdentifier));
        assert_eq!(quote_ident_for(postgres, "order").unwrap(), r#""order""#);
        assert_eq!(quote_ident_for(postgres, "nonconcurrently").unwrap(), "nonconcurrently");
        assert_eq!(quote_ident_for(ysql, "nonconcurrently").unwrap(), r#""nonconcurrently""#);
        assert_eq!(quote_ident_for(postgres, "app_user").unwrap(), "app_user");
        assert_eq!(quote_ident_for(postgres, "AppUser").unwrap(), "\"AppUser\"");
        assert_eq!(quote_ident_for(postgres, "we\"ird").unwrap(), "\"we\"\"ird\"");
    }
}
