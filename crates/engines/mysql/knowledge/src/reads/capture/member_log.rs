//! The server that keeps the list of a group is asked what it logged about a member that is missing from it.
use super::{database::DatabaseQuery, profile::CaptureHost};
use crate::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    member_log::{MAX_MEMBER_LOG_ENTRIES, MEMBER_LOG_SOURCE, MemberLogRequest},
    reads::{
        native::{error_log::context, local_context, member_log},
        session::QueryRead,
    },
};
use culprit_model::{Result, SharedResourceIdentity, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionStop};

/// One server, and the member that its list lacks.
pub struct MemberLog {
    pub server: SharedResourceIdentity,
    pub asked: MemberLogRequest,
}

impl MemberLog {
    async fn identify(&self, reader: &mut impl QueryRead) -> Result<(context::Context, String)> {
        let (server, at) = context::read(reader).await?;
        if server.instance.resource != self.server {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok((server, at))
    }
}

impl DatabaseQuery for MemberLog {
    type Context = context::Context;

    fn budget(requested: &CollectionBudget) -> CollectionBudget {
        requested.intersection(&CollectionBudget {
            max_queries: 24,
            max_snapshot_rows: MAX_MEMBER_LOG_ENTRIES as u32,
            page_rows: 1,
            page_bytes: 64 * 1024,
            total_bytes: 256 * 1024,
            statement_timeout_ms: 1_000,
            total_timeout_ms: 5_000,
            ..CollectionBudget::ordinary_read()
        })
    }

    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        _: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let (before, from) = self.identify(reader).await?;
        let found = member_log::read(reader, &self.asked, budget.max_snapshot_rows as usize).await?;
        let (after, until) = self.identify(reader).await?;
        if before != after {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut coverage = StateSourceCoverage::observed(MEMBER_LOG_SOURCE.into(), 1, found.complete);
        if !found.complete {
            coverage.stopped = Some(CollectionStop::RowLimit);
        }
        let log = Box::new(self.asked.clone().answer(from.clone(), found.entries)?);
        let owner = InstanceCapture {
            member: before.instance.resource.clone(),
            process_epoch: local_context::process_epoch(before.instance.started_second),
            observed_from: from,
            observed_until: until,
        };
        Ok((FrozenCapture::MemberLog { owner, log, coverage }, before))
    }

    async fn verify(&self, reader: &mut impl QueryRead, _: &impl CaptureHost, before: &Self::Context) -> Result<bool> {
        Ok(self.identify(reader).await?.0 == *before)
    }
}
