use culprit_protocol::CollectionBudget;

// Existing seven setup statements + three native three-query contexts + one fixed SHOW status query.
pub fn budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 17,
        max_snapshot_rows: 1,
        page_rows: 1,
        page_bytes: 32 * 1024,
        total_bytes: 32 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::default()
    }
}
pub fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}

use super::instance::InstanceQuery;
use crate::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    reads::{native, session::QueryRead},
};
use crate::{galera::MARIADB_GALERA_SOURCE, reads::native::galera};
use culprit_model::{ErrorCode, SourceState, StateSourceCoverage};
use culprit_model::{ObservationBounds, Result, SharedResourceIdentity};
use culprit_protocol::CollectionStop;
pub struct Galera;
impl InstanceQuery for Galera {
    type Context = (galera::Context, String);
    fn budget(requested: &CollectionBudget) -> CollectionBudget {
        bounded_budget(requested)
    }

    async fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        _limit: usize,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let context = galera::context(reader).await?;
        if *expected != context.instance.resource {
            return Err(CollectionStop::SourceChanged.error());
        }
        let status = if context.metadata.enabled == Some(true) {
            Some(match galera::capture_status(reader).await {
                Ok(status) => Ok(status),
                Err(error) if error.code == ErrorCode::PermissionDenied && error.detail.is_none() => Err(error),
                Err(error) => return Err(error),
            })
        } else {
            None
        };
        let after = galera::context(reader).await?;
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
                    unread_counts: Vec::new(),
                    part: None,
                    costliest: None,
                    refused: None,
                    unread_log: None,
                    unread_lock_waits: None,
                    unplaced: None,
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

        Ok((FrozenCapture::Galera { owner, metadata, point, coverage }, (context, until)))
    }
    async fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> Result<bool> {
        let (before, until) = before;

        let after = galera::context(reader).await?;
        Ok(before.same_source(&after) && ObservationBounds::new(until, &after.metadata.observed_at).is_some())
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
        unread_counts: Vec::new(),
        part: None,
        costliest: None,
        refused: None,
        unread_log: None,
        unread_lock_waits: None,
        unplaced: None,
    }
}
