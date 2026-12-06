//! Explicit Galera capture over the same owned MySQL/MariaDB native session and immutable snapshot protocol.
use crate::{
    connect::{Connector, Scope},
    native::{self, galera},
    read::{OwnedRead, ReadSession},
};
use culprit_core::telemetry::ReadWorkMetrics;
use culprit_model::{ErrorCode, ObservationBounds, Result, SharedResourceIdentity, SourceState, StateSourceCoverage};
use culprit_mysql_knowledge::frozen_capture::{FrozenCapture, InstanceCapture};
use culprit_mysql_knowledge::galera::MARIADB_GALERA_SOURCE;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

// Existing seven setup statements + three native three-query contexts + one fixed SHOW status query.
pub(crate) fn budget() -> CollectionBudget {
    use culprit_mysql_knowledge::reads::{DeclaredRead, Galera};
    (Galera::READ.budget)()
}
pub(crate) fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}
pub(crate) fn source(
    connector: Arc<Connector>,
    expected: SharedResourceIdentity,
    budget: &CollectionBudget,
) -> crate::telemetry::FrozenReader {
    Box::new(Reader {
        io: ReadSession::new(connector, bounded_budget(budget), Scope::Server),
        context: None,
        until: None,
        expected,
    })
}
struct Reader<R: OwnedRead> {
    io: R,
    context: Option<galera::Context>,
    until: Option<String>,
    expected: SharedResourceIdentity,
}
#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ReadWorkMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let context = galera::context(&mut self.io).await?;
        if self.expected != context.instance.resource {
            return Err(CollectionStop::SourceChanged.error());
        }
        let status = if context.metadata.enabled == Some(true) {
            Some(match galera::capture_status(&mut self.io).await {
                Ok(status) => Ok(status),
                Err(error) if error.code == ErrorCode::PermissionDenied && error.detail.is_none() => Err(error),
                Err(error) => return Err(error),
            })
        } else {
            None
        };
        let after = galera::context(&mut self.io).await?;
        let from = context.metadata.observed_at.clone();
        let until = after.metadata.observed_at.clone();
        if !context.same_source(&after) || ObservationBounds::new(&from, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let (point, coverage) = match status {
            None => (
                None,
                StateSourceCoverage {
                    source: MARIADB_GALERA_SOURCE.into(),
                    state: if context.metadata.enabled == Some(false) {
                        SourceState::NotApplicable
                    } else {
                        SourceState::Unavailable
                    },
                    records: 0,
                    complete_scope: false,
                    error_code: if context.metadata.enabled.is_none() { Some(ErrorCode::Unsupported) } else { None },
                    stopped: None,
                },
            ),
            Some(Err(error)) if error.code == ErrorCode::PermissionDenied && error.detail.is_none() => {
                (None, unavailable(error.code))
            }
            Some(Err(error)) => return Err(error),
            Some(Ok(status)) if status.is_empty() => (None, unavailable(ErrorCode::Unsupported)),
            Some(Ok(status)) => {
                let point = status.point(&from, &until)?;
                (
                    Some(Box::new(point)),
                    StateSourceCoverage::observed(MARIADB_GALERA_SOURCE.into(), 1, status.complete()),
                )
            }
        };
        let owner = InstanceCapture {
            member: context.instance.resource.clone(),
            process_epoch: native::local_context::process_epoch(context.instance.started_second),
            observed_from: from,
            observed_until: until.clone(),
        };
        let metadata = context.metadata.clone();
        self.context = Some(context);
        self.until = Some(until);
        Ok(FrozenCapture::Galera { owner, metadata, point, coverage })
    }
    async fn verify(&mut self) -> Result<bool> {
        let before = self.context.as_ref().ok_or_else(native::invalid)?;
        let after = galera::context(&mut self.io).await?;
        Ok(before.same_source(&after)
            && self
                .until
                .as_ref()
                .is_some_and(|until| ObservationBounds::new(until, &after.metadata.observed_at).is_some()))
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.io.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
fn unavailable(error: ErrorCode) -> StateSourceCoverage {
    StateSourceCoverage {
        source: MARIADB_GALERA_SOURCE.into(),
        state: SourceState::Unavailable,
        records: 0,
        complete_scope: false,
        error_code: Some(error),
        stopped: None,
    }
}
#[cfg(test)]
mod tests;
