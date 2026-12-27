//! Driver execution for PostgreSQL dated configuration and index changes; SQL and decoding live in Knowledge.
use crate::{
    interactive::{self, RECORDED_MAX_INDEXES},
    scan::CatalogChange,
};
use culprit_model::{
    Bounded, Result,
    catalog::CatalogChangeEvent,
    coverage::sources::INDEXES,
    error::DatabaseCode,
    message,
    period::{epoch, sql_timestamp},
};
use culprit_protocol::text_query::ArrayParameter;
use culprit_protocol::text_query::{QueryRead, query_one};

pub async fn changes(client: &mut impl QueryRead, since: &str) -> Result<Vec<CatalogChangeEvent>> {
    let Some(since_t) = epoch(since) else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    let Some(row) = query_one(client, &interactive::recorded_reload_sql()).await? else { return Ok(out) };
    let (reload, commit_ts) = interactive::decode_reload_change(&row, since_t);
    out.extend(reload.map(CatalogChange::into_event));
    if commit_ts {
        let Some(since_utc) = sql_timestamp(since).map(|t| format!("{t}+00")) else {
            return Ok(out);
        };
        let rows = client
            .query_array_rows(
                &interactive::recorded_indexes_sql(),
                ArrayParameter::Text(vec![since_utc]),
                RECORDED_MAX_INDEXES + 1,
            )
            .await;
        match rows {
            Ok(rows) => {
                let (rows, more) = Bounded::of(rows, RECORDED_MAX_INDEXES).into_parts();
                let created = rows.iter().filter_map(interactive::decode_index_created).map(CatalogChange::into_event);
                out.extend(created);
                if more {
                    let oldest = out.last().map_or(since, |change| &change.at).to_owned();
                    out.push(CatalogChangeEvent::older_unread(INDEXES, INDEXES, &oldest, RECORDED_MAX_INDEXES));
                }
            }
            Err(error) if has_no_commit_timestamps(&error) => {}
            Err(error) => {
                let title = message!("provider.postgres.change.indexes_unread");
                out.push(CatalogChangeEvent::unread(INDEXES, since.into(), title, error.message_source()));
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
    use culprit_model::catalog::CatalogEventKind::NotCompared;
    use culprit_model::error::{DatabaseFailure, Error, ErrorCode};
    use culprit_protocol::text_query::{Row, scripted::Reader};

    fn settings() -> Row {
        let on = [("reloaded", None), ("started", None), ("commit_ts", Some("on"))];
        Row::from_fields(on.map(|(name, value)| (name.into(), value.map(str::to_owned))))
    }

    #[tokio::test]
    async fn unread_index_dates_are_told_unless_the_server_keeps_none() {
        let failed = |state: &str| {
            Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state(state))
        };
        for (error, told) in [(failed("55000"), false), (failed("42501"), true)] {
            let mut reader = Reader { replies: [Ok(vec![settings()]), Err(error)].into(), ..Reader::default() };
            let found = changes(&mut reader, "2026-10-11T12:00:00Z").await.unwrap();
            assert_eq!(
                found.iter().map(|change| change.kind).collect::<Vec<_>>(),
                told.then_some(NotCompared).as_slice()
            );
        }
    }

    /// An index that was created before the oldest one of a list that was cut isn't an old index.
    #[tokio::test]
    async fn a_list_with_older_indexes_says_so_at_the_date_of_the_last_one_it_kept() {
        let index = |at: usize| {
            let date = format!("2026-10-12T{:02}:{:02}:00Z", 11 - at / 60, 59 - at % 60);
            Row::from_fields([
                ("schema".into(), Some("public".into())),
                ("table_name".into(), Some("orders".into())),
                ("index_name".into(), Some(format!("ix_{at}"))),
                ("at".into(), Some(date)),
            ])
        };
        for (rows, told) in [(200, None), (201, Some("2026-10-12T08:40:00Z"))] {
            let replies = [Ok(vec![settings()]), Ok((0..rows).map(index).collect())].into();
            let mut reader = Reader { replies, ..Reader::default() };
            let mut found = changes(&mut reader, "2026-10-11T12:00:00Z").await.unwrap();
            let gap = found.pop_if(|change| change.kind == NotCompared);
            assert_eq!(found.len(), 200);
            assert_eq!(gap.as_ref().map(|gap| gap.at.as_str()), told);
            let why = gap.map(|gap| (gap.object.unwrap(), gap.detail.unwrap().render()));
            assert_eq!(why, told.map(|_| ("indexes".into(), "Only the 200 newest indexes were read.".into())));
        }
    }
}
