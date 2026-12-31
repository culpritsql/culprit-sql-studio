//! A focused followup admits only a still-observed original statement and wait before reading page metadata.
use super::*;
use crate::activity::reads::held::RequestLocator;
use crate::activity::reads::held::participants::Check;

use crate::request_work::asked_texts::AskedTexts;
use crate::request_work::page_waits::RequestPageEvidence;
use crate::request_work::page_waits::capture::{PageWaitFocusCheck, PageWaitLookup};
use culprit_protocol::boxed;

/// What to do if the request can't be followed to its page.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Otherwise {
    Stop,
    /// Look at the page alone. It can still tell what it belongs to.
    ReadPage,
}

impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn read_page_wait_focus(
        &mut self,
        lookup: &PageWaitLookup,
        resource: Option<(&SharedResourceIdentity, &SourcePartition)>,
    ) -> Result<(PageWaitCapture, PageWaitFocusCheck)> {
        let (capture, mut check) = boxed(|| self.follow_page_wait(lookup, resource, Otherwise::ReadPage)).await?;
        // The page has its whole answer here. What those ran who waited is only added to it.
        if let Some(ran) = &lookup.ran {
            let (answers, failed) = self.read_recorded_texts(ran).await?;
            check.texts = Some(AskedTexts::new(answers, failed));
        }
        Ok((capture, check))
    }

    pub(super) async fn follow_page_wait(
        &mut self,
        lookup: &PageWaitLookup,
        resource: Option<(&SharedResourceIdentity, &SourcePartition)>,
        otherwise: Otherwise,
    ) -> Result<(PageWaitCapture, PageWaitFocusCheck)> {
        let origin = lookup.origin.as_origin();
        if !RequestLocator::accepts(origin.work()) {
            return Err(invalid_data());
        }
        if origin.database_writable.is_none() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let initial = match resource {
            Some((resource, partition)) => context::initial_shared_focus(self, resource, partition).await?,
            None => context::initial(self).await?,
        };
        initial.authority.require_run()?;
        let current = initial.capture_context()?;
        if current.writable.is_none() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if current.database != *origin.target.database().ok_or_else(invalid_data)?
            || current.epoch != lookup.epoch
            || initial.authority.source_partition()? != *origin.partition
            || current.writable != origin.database_writable
            || !chronological(&[&canonical_time(origin.observed_at)?, &current.at])
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let session = native_id(&origin.actor.session.id)?;
        let request = native_id(&origin.actor.request.as_ref().ok_or_else(invalid_data)?.id)?;
        let frame = self
            .read_frame(
                &sql::focused_observation(self.options.identity, self.request_page_server_read_capability),
                [1, session, request, self.census_scope.native_parameter()].map(SqlParameter::Integer).to_vec(),
            )
            .await?;
        if !initial.matches_initial(&frame) || frame.records.len() > 1 {
            return Err(CollectionStop::SourceChanged.error());
        }
        let checked = frame.records.first().map(|record| Check::from_record(record, &frame.context.at));
        let recheck = checked.map(|check| check.recheck_wait_lookup(lookup));
        let (request, wait) =
            recheck.as_ref().map_or((PageWaitRequestState::Missing, PageWaitRelation::Unqualified), |check| {
                (check.request, check.wait)
            });
        let mut result = PageWaitFocusCheck {
            observed_from: current.at,
            observed_until: frame.context.at.clone(),
            request,
            wait,
            page: None,
            texts: None,
        };
        let still_waits = result.permits_page_lookup(origin.observed_at);
        let address = PageAddress::parse(&lookup.resource.native.id);
        // Everybody shares tempdb, so a request of another database can't be followed to its pages.
        let elsewhere =
            address.is_some_and(|address| shared_tempdb::Context::accepts(address) && !initial.accepts(address));
        let capture = if still_waits && !elsewhere {
            // This focus is the original request/coordinator point, not permission to discover other tasks.
            let tasks = vec![None; frame.records.len()];
            let population = task_waits::Population {
                frame,
                tasks,
                limited: false,
                unread: None,
                refusal: None,
                long_waits_failure: None,
            };
            boxed(|| self.capture_selected_page_wait_targets(population, initial, LookupAdmission::OriginalFocus))
                .await?
        } else {
            let is_known = still_waits || request.ends_wait(wait);
            if let Some(address) = address.filter(|_| is_known && otherwise == Otherwise::ReadPage) {
                result.page = self.read_page_alone(address, &initial, origin.observed_at, &frame.context.at).await?;
            }
            // The request of the poll stays the only one. Nobody else takes the place of one that has gone.
            let frame = ActivityFrame { context: frame.context, records: Vec::new() };
            self.finish_page_capture(frame, Vec::new(), false, initial).await?
        };
        result.observed_until = capture.snapshot.observed_until.clone();
        if let Some(checked) =
            capture.snapshot.observations.first().and_then(|row| row.after_check.as_ref().or(row.before_check.as_ref()))
        {
            result.request = checked.request;
            result.wait = checked.wait;
        }
        if !result.is_valid_after(origin.observed_at) {
            return Err(invalid_data());
        }
        let read_at = result.page.as_ref().and_then(|page| Some(page.read.as_ref()?.observed_at.as_str()));
        if read_at.is_some_and(|at| !chronological(&[at, &result.observed_until])) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok((capture, result))
    }
}

fn native_id(value: &str) -> Result<i64> {
    let id: i32 = value.parse().map_err(|_| invalid_data())?;
    if id < 0 || id.to_string() != value {
        return Err(invalid_data());
    }
    Ok(i64::from(id))
}
