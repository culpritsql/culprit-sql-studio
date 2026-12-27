//! Planner privilege isolation for PostgreSQL-wire engines (`EXPLAIN` evaluates reachable functions/operators).
use crate::{PlanPolicy, QueryRead};
use culprit_model::Result;
use culprit_pgwire::rows::tagged;
use futures_util::future::BoxFuture;

/// Culprit's own statements here: the catalog first and only, temporary objects last.
pub const CATALOG_PATH: &str = "SET LOCAL search_path = pg_catalog, pg_temp";
const DEFAULT_SEARCH_PATH: &str = "SET LOCAL search_path TO DEFAULT";
const DEFAULT_JIT: &str = "SET LOCAL jit TO DEFAULT";
/// A person's statement is planned as the database would, also in a session of Culprit's own statements.
pub const AS_THE_DATABASE: &str =
    "SET LOCAL search_path TO DEFAULT\n/* culprit */; SET LOCAL jit TO DEFAULT\n/* culprit */";

/// Run one selected read on the catalog path. Never expose a successful result if the transaction could not close.
pub async fn on_catalog<T>(
    reader: &mut impl QueryRead,
    read: impl for<'a> FnOnce(&'a mut dyn QueryRead) -> BoxFuture<'a, Result<T>>,
) -> Result<T> {
    open_catalog(reader).await?;
    let result = read(reader).await;
    close_catalog(reader, result).await
}

/// Undo something on the connection it was done on. Nothing is sent once that connection has ended: another one never
/// had the transaction, the prepared statement or the lock.
pub async fn clean_up(reader: &mut impl QueryRead, sql: &str) -> Result<()> {
    if reader.connection_ended() { Ok(()) } else { reader.batch_execute(sql).await }
}

/// Enter a read-only catalog-scoped transaction with every setup statement tagged.
pub async fn open_catalog(reader: &mut impl QueryRead) -> Result<()> {
    let setup = format!("{}; {}", tagged("BEGIN READ ONLY"), tagged(CATALOG_PATH));
    if let Err(error) = reader.batch_execute(&setup).await {
        return close_catalog(reader, Err(error)).await;
    }
    Ok(())
}

/// Roll back a catalog-scoped transaction; an unconfirmed rollback always overrides the read's outcome.
pub async fn close_catalog<T>(reader: &mut impl QueryRead, result: Result<T>) -> Result<T> {
    after_release(result, clean_up(reader, "ROLLBACK").await)
}

pub async fn begin(client: &mut impl QueryRead, elevated: bool, policy: &PlanPolicy) -> Result<()> {
    open_catalog(client).await?;
    if elevated {
        let refused = match (policy.foreign_code)(client).await {
            Ok(owners) if owners.is_empty() => None,
            Ok(owners) => Some((policy.withheld)(&owners)),
            Err(e) => Some(e),
        };
        if let Some(e) = refused {
            return finish(client, Err(e)).await;
        }
    }
    let as_the_database = format!("{}; {}", tagged(DEFAULT_SEARCH_PATH), tagged(DEFAULT_JIT));
    if let Err(e) = client.batch_execute(&as_the_database).await {
        return finish(client, Err(e)).await;
    }
    Ok(())
}

/// If cleanup is uncertain, callers must stop using the session, even when
/// the first error would normally permit a plan with typed placeholders.
pub(crate) fn after_release<T>(operation: Result<T>, released: Result<()>) -> Result<T> {
    released.map_err(|_| culprit_protocol::CollectionStop::CancellationUnconfirmed.error())?;
    operation
}

/// Never dispatch a further operation on an uncertain or lost session.
/// The owner still closes the dedicated connection regardless of this outcome.
pub(crate) async fn reset_experiment<T>(client: &mut impl QueryRead, reset: &str, result: Result<T>) -> Result<T> {
    use culprit_protocol::CollectionStop;
    if result.as_ref().is_err_and(|error| {
        error.code == culprit_model::ErrorCode::ConnectionFailed
            || matches!(
                CollectionStop::from_error(error),
                CollectionStop::CancellationUnconfirmed | CollectionStop::Cancelled
            )
    }) {
        return result;
    }
    after_release(result, client.batch_execute(reset).await)
}

/// Always attempt both operations, even when a failed transaction could not be rolled back.
pub async fn end(client: &mut impl QueryRead) -> Result<()> {
    let rollback = clean_up(client, "ROLLBACK").await;
    let unlock = clean_up(client, "SELECT pg_catalog.pg_advisory_unlock_all()").await;
    after_release(Ok(()), rollback.and(unlock))
}

/// A successful plan is only usable after the associated transaction and locks are released.
pub(crate) async fn finish<T>(client: &mut impl QueryRead, result: Result<T>) -> Result<T> {
    end(client).await?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    use culprit_protocol::CollectionStop;

    #[derive(Default)]
    struct Reader {
        calls: Vec<String>,
        fail_at: Option<usize>,
        fail_cleanup: bool,
        /// The statement that fails takes the connection with it.
        ends: bool,
    }

    #[async_trait::async_trait]
    impl crate::read::QueryRead for Reader {
        fn connection_ended(&self) -> bool {
            self.ends && self.fail_at.is_some_and(|at| self.calls.len() >= at)
        }
        async fn query(&mut self, sql: &str, _limit: usize) -> Result<Vec<culprit_pgwire::rows::Row>> {
            self.calls.push(sql.to_owned());
            if self.fail_at == Some(self.calls.len()) || (self.fail_cleanup && sql == "ROLLBACK") {
                let stop = if self.ends { CollectionStop::TimedOut } else { CollectionStop::SourceUnavailable };
                return Err(stop.error());
            }
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn experiment_reset_requires_settlement_and_takes_precedence_over_a_primary_error() {
        for failed_cleanup in [1, 2] {
            let mut reader = Reader { fail_at: Some(failed_cleanup), ..Reader::default() };
            let released = finish(&mut reader, Ok(42)).await;
            let error = reset_experiment(&mut reader, "reset", released).await.unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
            assert_eq!(reader.calls, ["ROLLBACK", "SELECT pg_catalog.pg_advisory_unlock_all()"]);
        }
        let mut reader = Reader { fail_at: Some(1), ..Reader::default() };
        let primary: Result<()> = Err(CollectionStop::InvalidPage.error());
        let error = reset_experiment(&mut reader, "reset", primary).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(reader.calls, ["reset"]);

        let mut reader = Reader::default();
        assert_eq!(reset_experiment(&mut reader, "reset", Ok(42)).await.unwrap(), 42);
        assert_eq!(reader.calls, ["reset"]);
    }

    #[tokio::test]
    async fn a_cancelled_or_disconnected_experiment_never_issues_another_statement() {
        for failure in [
            CollectionStop::Cancelled.error(),
            culprit_model::Error::new(
                culprit_model::ErrorCode::ConnectionFailed,
                culprit_model::t!("provider.pgwire.connect.closed"),
            ),
        ] {
            let code = failure.code;
            let mut reader = Reader::default();
            let error = reset_experiment::<()>(&mut reader, "reset", Err(failure)).await.unwrap_err();
            assert_eq!(error.code, code);
            assert!(reader.calls.is_empty());
        }
    }

    /// Another connection never had the transaction or the prepared statement. Cleaning up there would cost a login.
    #[tokio::test]
    async fn nothing_is_cleaned_up_after_the_connection_has_ended() {
        let fixture = &crate::policy::fixture(crate::fixture::POSTGRES).plan;
        let policy = PlanPolicy {
            prepared: crate::PreparedPlan {
                parameters: |_| Box::pin(async { Ok(1) }),
                explain: |_| "EXPLAIN".to_owned(),
                ..fixture.prepared
            },
            ..*fixture
        };
        for ends in [true, false] {
            // Two statements begin the transaction, three prepare the plan, and the sixth explains it.
            for fail_at in 1..=6 {
                let mut reader = Reader { fail_at: Some(fail_at), ends, ..Reader::default() };
                let planned = crate::generic::plan_json(&mut reader, "SELECT $1", 150_000, true, &policy).await;
                let error = planned.unwrap_err();
                let stop = if ends { CollectionStop::TimedOut } else { CollectionStop::SourceUnavailable };
                assert_eq!(CollectionStop::from_error(&error), stop, "{:?}", reader.calls);
                assert_eq!(reader.calls.len() == fail_at, ends, "{:?}", reader.calls);
            }
        }
        let mut reader = Reader { fail_at: Some(2), ends: true, ..Reader::default() };
        fn read(reader: &mut dyn QueryRead) -> BoxFuture<'_, Result<()>> {
            Box::pin(reader.batch_execute("read"))
        }
        let error = on_catalog(&mut reader, read).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        assert_eq!(reader.calls.len(), 2, "{:?}", reader.calls);

        let mut reader = Reader { fail_at: Some(2), ..Reader::default() };
        assert!(on_catalog(&mut reader, read).await.is_err());
        assert_eq!(reader.calls.last().unwrap(), "ROLLBACK");

        let mut reader = Reader { fail_at: Some(2), fail_cleanup: true, ..Reader::default() };
        let error = on_catalog(&mut reader, read).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(reader.calls.last().unwrap(), "ROLLBACK");
    }

    #[tokio::test]
    async fn planning_transaction_dispatch_preserves_original_batches_tags_and_cleanup_order() {
        assert_eq!(AS_THE_DATABASE, format!("{}; {}", tagged(DEFAULT_SEARCH_PATH), tagged(DEFAULT_JIT)));
        let mut reader = Reader::default();
        begin(&mut reader, false, &crate::policy::fixture(crate::fixture::POSTGRES).plan).await.unwrap();
        end(&mut reader).await.unwrap();
        assert_eq!(
            reader.calls,
            [
                format!("{}; {}", tagged("BEGIN READ ONLY"), tagged(CATALOG_PATH)),
                format!("{}; {}", tagged("SET LOCAL search_path TO DEFAULT"), tagged("SET LOCAL jit TO DEFAULT")),
                "ROLLBACK".to_owned(),
                "SELECT pg_catalog.pg_advisory_unlock_all()".to_owned(),
            ]
        );
        for statement in reader.calls[0].split(';').chain(reader.calls[1].split(';')) {
            assert!(statement.trim().ends_with(culprit_pgwire::rows::TAG), "{statement:?}");
        }
    }
}
