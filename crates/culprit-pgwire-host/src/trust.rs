//! Planner privilege isolation for PostgreSQL-wire engines (`EXPLAIN` evaluates reachable functions/operators).
use crate::{PlanPolicy, QueryRead};
use culprit_model::Result;
use culprit_pgwire::rows::tagged;
use futures_util::future::BoxFuture;

/// Culprit's own statements here: the catalog first and only, temporary objects last.
pub const CATALOG_PATH: &str = "SET LOCAL search_path = pg_catalog, pg_temp";

/// Run one selected read on the catalog path. Never expose a successful result if the transaction could not close.
pub async fn on_catalog<T>(
    reader: &mut impl QueryRead,
    read: impl for<'a> FnOnce(&'a mut dyn QueryRead) -> BoxFuture<'a, Result<T>>,
) -> Result<T> {
    open(reader).await?;
    let result = read(reader).await;
    let rollback = reader.batch_execute("ROLLBACK").await;
    after_release(result, rollback)
}

async fn open(reader: &mut impl QueryRead) -> Result<()> {
    let setup = format!("{}; {}", tagged("BEGIN READ ONLY"), tagged(CATALOG_PATH));
    if let Err(error) = reader.batch_execute(&setup).await {
        return after_release(Err(error), reader.batch_execute("ROLLBACK").await);
    }
    Ok(())
}

pub async fn begin(client: &mut impl QueryRead, elevated: bool, policy: &PlanPolicy) -> Result<()> {
    open(client).await?;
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
    if let Err(e) = client.batch_execute("SET LOCAL search_path TO DEFAULT").await {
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

/// Always attempt both operations, even when a failed transaction could not be rolled back.
pub async fn end(client: &mut impl QueryRead) -> Result<()> {
    let rollback = client.batch_execute("ROLLBACK").await;
    let unlock = client.batch_execute("SELECT pg_catalog.pg_advisory_unlock_all()").await;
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

    #[tokio::test]
    async fn planning_transaction_dispatch_preserves_original_batches_tags_and_cleanup_order() {
        #[derive(Default)]
        struct Reader {
            calls: Vec<String>,
        }
        #[async_trait::async_trait]
        impl crate::read::QueryRead for Reader {
            async fn query(&mut self, sql: &str, _limit: usize) -> Result<Vec<culprit_pgwire::rows::Row>> {
                self.calls.push(sql.to_owned());
                Ok(vec![])
            }
        }
        let mut reader = Reader::default();
        begin(&mut reader, false, &crate::policy::fixture(crate::fixture::POSTGRES).plan).await.unwrap();
        end(&mut reader).await.unwrap();
        assert_eq!(
            reader.calls,
            [
                format!("{}; {}", tagged("BEGIN READ ONLY"), tagged(CATALOG_PATH)),
                "SET LOCAL search_path TO DEFAULT".to_owned(),
                "ROLLBACK".to_owned(),
                "SELECT pg_catalog.pg_advisory_unlock_all()".to_owned(),
            ]
        );
    }
}
