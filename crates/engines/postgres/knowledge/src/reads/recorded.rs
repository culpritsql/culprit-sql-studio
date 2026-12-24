//! Driver execution for PostgreSQL dated configuration and index changes; SQL and decoding live in Knowledge.
use crate::{interactive, scan::CatalogChange};
use culprit_model::{
    Result,
    error::DatabaseCode,
    period::{epoch, sql_timestamp},
};
use culprit_protocol::text_query::ArrayParameter;
use culprit_protocol::text_query::{QueryRead, query_one};

pub async fn changes(client: &mut impl QueryRead, since: &str) -> Result<Vec<CatalogChange>> {
    let Some(since_t) = epoch(since) else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    let Some(row) = query_one(client, &interactive::recorded_reload_sql()).await? else { return Ok(out) };
    let (reload, commit_ts) = interactive::decode_reload_change(&row, since_t);
    if let Some(change) = reload {
        out.push(change);
    }
    if commit_ts {
        let Some(since_utc) = sql_timestamp(since).map(|t| format!("{t}+00")) else {
            return Ok(out);
        };
        let rows = client
            .query_array_rows(
                &interactive::recorded_indexes_sql(),
                ArrayParameter::Text(vec![since_utc]),
                interactive::RECORDED_MAX_INDEXES,
            )
            .await;
        match rows {
            Ok(rows) => out.extend(rows.iter().filter_map(interactive::decode_index_created)),
            Err(error) if has_no_commit_timestamps(&error) => {}
            Err(error) => {
                out.push(CatalogChange::IndexesUnread { since: since.into(), reason: error.message_source() })
            }
        }
    }
    Ok(out)
}

/// Commit timestamps from before the setting was turned on raise an error on some versions; nothing to date then.
fn has_no_commit_timestamps(error: &culprit_model::Error) -> bool {
    let code = error.diagnostic().and_then(|diagnostic| diagnostic.native_code());
    code.is_some_and(|code| Some(code) == DatabaseCode::sql_state("55000"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::error::{DatabaseFailure, Error, ErrorCode};
    use culprit_protocol::text_query::{Row, scripted::Reader};

    #[tokio::test]
    async fn unread_index_dates_are_told_unless_the_server_keeps_none() {
        let failed = |state: &str| {
            Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state(state))
        };
        for (error, told) in [(failed("55000"), false), (failed("42501"), true)] {
            let settings = Row::from_fields([
                ("reloaded".into(), None),
                ("started".into(), None),
                ("commit_ts".into(), Some("on".into())),
            ]);
            let mut reader = Reader { replies: [Ok(vec![settings]), Err(error)].into(), ..Reader::default() };
            let found = changes(&mut reader, "2026-10-11T12:00:00Z").await.unwrap();
            assert_eq!(found.iter().any(|change| matches!(change, CatalogChange::IndexesUnread { .. })), told);
            assert_eq!(found.len(), usize::from(told));
        }
    }
}
