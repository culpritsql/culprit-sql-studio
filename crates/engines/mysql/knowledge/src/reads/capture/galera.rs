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

use super::{instance::InstanceQuery, recipes::rights::OPEN};
use crate::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    reads::{native, session::QueryRead},
};
use crate::{galera::MARIADB_GALERA_SOURCE, reads::native::galera};
use culprit_model::{
    ErrorCode, SourceFailure, StateSourceCoverage,
    coverage::{SourcePart, WhyPartial},
};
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
                match context.metadata.enabled {
                    Some(false) => StateSourceCoverage::not_applicable(MARIADB_GALERA_SOURCE.into()),
                    _ => unavailable(ErrorCode::Unsupported),
                },
            ),
            Some(Err(error)) if error.code == ErrorCode::PermissionDenied && error.detail.is_none() => {
                (None, unavailable(SourceFailure::of(&error, OPEN)))
            }
            Some(Err(error)) => return Err(error),
            Some(Ok(status)) if status.is_empty() => (None, unavailable(ErrorCode::Unsupported)),
            Some(Ok(status)) => {
                let point = status.point(&from, &until, context.node_name.clone())?;
                (
                    Some(Box::new(point)),
                    StateSourceCoverage::collected(MARIADB_GALERA_SOURCE.into(), 1)
                        .with_part((!status.complete()).then_some(SourcePart::Because(WhyPartial::LeftOut))),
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
fn unavailable(failure: impl Into<SourceFailure>) -> StateSourceCoverage {
    StateSourceCoverage::unavailable(MARIADB_GALERA_SOURCE.into(), failure, None)
}
