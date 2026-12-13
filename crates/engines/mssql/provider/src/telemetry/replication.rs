//! Database replication snapshots reuse the scan's native families and the common frozen-source lifecycle.
use crate::{
    conn::Pool,
    local_source::Context,
    read::{NativeRead, ReadError, ReadSession, invalid_data},
};
use culprit_model::{Result, time::ObservationBounds};
use culprit_mssql_knowledge::replication::ReplicationFrame;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

// Existing worst-case MI: 3 initial + 2 AG + 1 geo + 3 frame recheck + 3 final = 12 reader dispatches.
// Azure HS: 2 initial + 1 pressure + 1 geo + 1 layout + 1 topology + 1 frame + 1 final + 1 topology final = 9 (+1 local-state data query when that native layout is available).
const MAX_TOTAL_QUERIES: u32 = 13; // Reader envelope plus the existing one-session SET dispatch.

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        max_snapshot_rows: crate::replication::MAX_REPLICAS as u32,
        max_queries: MAX_TOTAL_QUERIES,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::upper_limits()
    })
}

pub type ReplicationCapture = Box<dyn NativeFrozenCapture<Frame = ReplicationFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(pool: Arc<Pool>, budget: &CollectionBudget, host: String, port: u16) -> Result<ReplicationCapture> {
    let budget = bounded_budget(budget);
    let limit = budget.max_snapshot_rows as usize;
    let io = ReadSession::collection(pool, budget)?;
    Ok(Box::new(Reader { io, host, port, limit, owner: None, replica_authority: None }))
}
struct Reader<R: NativeRead> {
    io: R,
    limit: usize,
    host: String,
    port: u16,
    owner: Option<Context>,
    replica_authority: Option<crate::replication::authority::Witness>,
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for Reader<R> {
    type Frame = ReplicationFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<ReplicationFrame> {
        let before = Context::read(&mut self.io, &self.host, self.port).await?;
        // Azure keeps its native pressure fence. This source-specific route does not relax the generic state
        // adapter's platform/role policy, and boxed SQL/MI never parse an Azure-only pressure view here.
        if before.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
            culprit_mssql_knowledge::resources::reads::admission::admit_resources(&mut self.io)
                .await
                .map_err(ReadError::into_error)?;
        }
        let mut observed = crate::replication::read_selected(&mut self.io, before.activity.edition, self.limit).await?;
        let scope = if before.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
            let remaining = observed.remaining(self.limit);
            let scope = crate::replication::authority::scope(&before).ok();
            let (parts, witness) =
                crate::replication::authority::selected(&mut self.io, &before, scope.as_ref(), remaining).await?;
            observed.parts.extend(parts);
            self.replica_authority = witness;
            scope
        } else {
            None
        };
        let after = before.recheck(&mut self.io, &self.host, self.port).await?;
        let context = before.completed(&after)?;
        let (rows, sources) = observed.into_records(
            before.is_qualified() && after.is_qualified(),
            before.qualification_error.or(after.qualification_error),
        );
        if self
            .replica_authority
            .as_ref()
            .is_some_and(|witness| ObservationBounds::new(&witness.observed_at, &context.observed_until).is_none())
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.owner = Some(after);
        Ok(ReplicationFrame { context, scope, rows, sources })
    }

    async fn verify(&mut self) -> Result<bool> {
        let owner = self.owner.as_ref().ok_or_else(invalid_data)?;
        let after = owner.recheck(&mut self.io, &self.host, self.port).await?;
        match owner.completed(&after) {
            Ok(_) => match &self.replica_authority {
                Some(witness) => witness.verify(&mut self.io, &after).await,
                None => Ok(true),
            },
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(any(test, feature = "native-test-support"))]
mod native_tests;
#[cfg(feature = "native-test-support")]
pub use native_tests::{ReplicationQualificationHost, run_replication_qualification};
#[cfg(test)]
mod tests;
