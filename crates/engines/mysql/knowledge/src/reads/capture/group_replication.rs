use culprit_protocol::CollectionBudget;

pub fn budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 23,
        max_snapshot_rows: 256,
        page_rows: 64,
        page_bytes: 256 * 1024,
        total_bytes: 1024 * 1024,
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
use crate::{group_replication::MYSQL_GROUP_MAX_MEMBERS, reads::native::group_replication as group};
use culprit_model::{ObservationBounds, Result, SharedResourceIdentity};
use culprit_protocol::CollectionStop;
pub struct GroupReplication;
impl InstanceQuery for GroupReplication {
    type Context = (group::Context, String);
    fn budget(requested: &CollectionBudget) -> CollectionBudget {
        bounded_budget(requested)
    }
    fn row_limit(budget: &CollectionBudget) -> usize {
        MYSQL_GROUP_MAX_MEMBERS.min(budget.max_snapshot_rows as usize / 2)
    }
    async fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        limit: usize,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let (context, from) = group::context(reader).await?;
        if *expected != context.instance.resource {
            return Err(CollectionStop::SourceChanged.error());
        }
        let observed = group::read(reader, &context, limit).await?;
        // One statement said both which server this is and that it has no group. Nothing could have changed in between.
        let until = if context.metadata.names_a_group() {
            let (after, until) = group::context(reader).await?;
            if !context.same_source(&after) {
                return Err(CollectionStop::SourceChanged.error());
            }
            until
        } else {
            from.clone()
        };
        let owner = InstanceCapture {
            member: context.instance.resource.clone(),
            process_epoch: native::local_context::process_epoch(context.instance.started_second),
            observed_from: from,
            observed_until: until.clone(),
        };
        let metadata = context.metadata.clone();

        Ok((
            FrozenCapture::GroupReplication { owner, metadata, points: observed.rows, coverage: observed.coverage },
            (context, until),
        ))
    }
    async fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> Result<bool> {
        let (before, until) = before;
        if !before.metadata.names_a_group() {
            return Ok(true);
        }
        let (after, at) = group::context(reader).await?;
        Ok(before.same_source(&after) && ObservationBounds::new(until, &at).is_some())
    }
}
