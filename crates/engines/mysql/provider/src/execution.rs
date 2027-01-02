//! Interactive work owns a single session through confirmed shutdown. Native reads and
//! their interpretation stay with the same declarations used by retained evidence.

use crate::{
    connect::{Connector, Scope},
    read::{OwnedRead, ReadSession, confirmed_result},
};
use culprit_model::Result;
use culprit_mysql_knowledge::{
    read_request::progress_session_id,
    reads::{
        acquire::{
            application_locks, deadlocks,
            live::{LiveReply, live_rows},
            pressure,
        },
        capture::progress::{MAX_SOURCE_QUERIES, bounded, interactive},
        session::SessionHost,
    },
    request_work::MysqlProgress,
};
use culprit_protocol::CollectionBudget;
use std::{sync::Arc, time::Duration};

/// Interactive acquisition can request one native plan within the observed event bracket.
pub(crate) const MAX_LIVE_QUERIES: u32 = MAX_SOURCE_QUERIES + 1;

pub(crate) fn live_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, MAX_LIVE_QUERIES)
}

pub(crate) async fn query_progress(
    connector: &Arc<Connector>,
    session: &str,
    with_plan: bool,
) -> Result<MysqlProgress> {
    let session_id = progress_session_id(session)?;
    let budget = live_budget(&culprit_read::application_budget(Duration::ZERO));
    let mut reader = ReadSession::new(connector.clone(), budget.clone(), Scope::Server);
    query_progress_from(&mut reader, connector, session_id, &budget, with_plan).await
}

pub(crate) async fn query_progress_from(
    reader: &mut impl OwnedRead,
    connector: &Connector,
    session: u64,
    budget: &CollectionBudget,
    with_plan: bool,
) -> Result<MysqlProgress> {
    let result = interactive(reader, connector, session, budget, with_plan).await;
    confirmed_result(reader, result).await
}

pub(crate) async fn live(connector: &Arc<Connector>, production: bool) -> Result<LiveReply> {
    let mut reader = ReadSession::application(connector.clone(), Scope::Server);
    live_from(&mut reader, connector.as_ref(), production).await
}

async fn live_from(reader: &mut impl OwnedRead, host: &impl SessionHost, production: bool) -> Result<LiveReply> {
    let result = async {
        let now = pressure::observed_at(reader).await?;
        let rows =
            live_rows(reader, host.target(), production, host.flavor(), host.version().unwrap_or_default()).await?;
        let mut blocking = deadlocks::blocking_evidence(reader).await;
        let owner = host.owner();
        application_locks::add_holders(reader, &rows, &mut blocking, host.flavor(), owner.grammar()).await;
        let latest = deadlocks::last_statements(reader, host.flavor(), owner.grammar(), &mut blocking.notes).await;
        Ok(rows.project(now, blocking, latest, owner.grammar()))
    }
    .await;
    confirmed_result(reader, result).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        progress::test_support::connector,
        read::test_support::Read,
        rows::{Rec, Value},
    };
    use culprit_mysql_knowledge::{
        lock_capture::last_statements_sqls, reads::capture::progress::bounded_budget, scan::pressure::NOW_SQL,
    };
    use culprit_protocol::{CollectionStop, SourceShutdown};

    #[test]
    fn interactive_progress_allows_one_extra_plan_phase_with_the_same_evidence_limits() {
        let limits = CollectionBudget::upper_limits();
        let live = live_budget(&limits);
        assert_eq!(live.max_queries, 25);
        assert_eq!(live.max_snapshot_rows, 1);
        assert_eq!(live.page_rows, 1);
        assert_eq!(live.statement_timeout_ms, 1_000);
        assert_eq!(live.total_timeout_ms, 5_000);
        let recorded = bounded_budget(&limits);
        assert_eq!(recorded, CollectionBudget { max_queries: 24, ..live });
        assert_eq!(live_budget(&recorded), recorded);
    }

    #[tokio::test]
    async fn a_failed_live_clock_or_process_list_settles_before_returning_the_first_error() {
        for failed_read in 1..=2 {
            for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
                let mut replies = Vec::new();
                if failed_read == 2 {
                    replies.push(Ok(vec![]));
                }
                replies.push(Err(CollectionStop::TimedOut.error()));
                let mut io = Read::with(replies);
                io.shutdown = Some(shutdown);
                let error = live_from(&mut io, connector().as_ref(), true).await.err().unwrap();
                let expected = if shutdown == SourceShutdown::Quiescent {
                    CollectionStop::TimedOut
                } else {
                    CollectionStop::CancellationUnconfirmed
                };
                assert_eq!(CollectionStop::from_error(&error), expected);
                assert_eq!(io.queries.len(), failed_read);
                assert_eq!(io.closed, 1);
            }
        }
    }

    #[tokio::test]
    async fn live_evidence_uses_one_clock_and_requires_confirmed_completion() {
        let now = "2026-01-01T00:00:00Z";
        for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
            let clock = Rec::from_values(vec![("now", Value::from(now))]);
            let mut replies = vec![Ok(vec![clock]), Ok(vec![])];
            // Nobody waits for a row or a table, and nothing is known about the instrument.
            let version = Rec::from_values(vec![("version", Value::from("8.4.6"))]);
            replies.push(Ok(vec![version]));
            replies.extend(
                ["how many wait for a row", "for whom", "who waits for a table", "the list"].map(|_| Ok(vec![])),
            );
            replies.extend(last_statements_sqls().map(|_| Ok(vec![])));
            let mut io = Read::with(replies);
            io.shutdown = Some(shutdown);
            let result = live_from(&mut io, connector().as_ref(), true).await;
            assert_eq!(io.queries[0].0, NOW_SQL);
            assert!(io.replies.is_empty());
            assert_eq!(io.closed, 1);
            if shutdown == SourceShutdown::Unconfirmed {
                assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::CancellationUnconfirmed);
            } else {
                let reply = result.unwrap();
                assert_eq!(reply.taken_at, now);
                assert!(reply.sessions.is_empty());
                assert!(reply.session_actions.is_empty());
            }
        }
    }
}
