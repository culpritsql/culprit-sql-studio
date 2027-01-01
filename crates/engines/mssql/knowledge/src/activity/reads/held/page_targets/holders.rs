//! Explicit original-task investigation. Ordinary activity/page/writer reads never invoke this profile.
mod declared;
pub mod decode;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod sql;
pub use declared::PageTaskHolders;

use super::*;
use crate::activity::reads::held::participants::{Check, matches_owner};
use crate::activity::reads::held::{ActivityRecord, NativeStatement, RequestLocator};
use crate::request_work::page_waits::holders::{
    HolderLookup, HolderRead as NativeHolderRead, HolderWireSize, NativeHolderObservation,
};
use crate::rights;
use culprit_model::SourceFailure;
use culprit_protocol::boxed;
use decode::HolderRead;

const HOLDER_POINT_ROWS: usize = (MAX_PAGE_TASK_HOLDER_ROWS as usize) * 2 + 1;
const ENVELOPE_BYTES: usize = 4096;
const JSON_BYTES_PER_UTF16_BYTE: usize = 3;
const MAX_HOLDER_QUERIES: u32 = 28;

/// Existing page safety limits plus finite selected-holder metadata/SQL and final page/native-owner checks.
/// This is an admission ceiling, not a measured cost qualification or a default collection route.
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = crate::request_work::page_waits::budget::bounded_budget(requested);
    budget.max_queries = requested.max_queries.min(MAX_HOLDER_QUERIES);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(1);
    budget.page_rows = budget.page_rows.min(1);
    budget
}

pub struct PageTaskHolderCapture {
    pub read: NativeHolderRead,
    pub guard: PageWaitGuard,
}

impl<R: SqlServerSession> ActivityReader<R> {
    /// The caller publishes only after the existing native reader confirms close. Point relationships are
    /// never an atomic latch-owner snapshot or permission to retry on another pooled connection.
    pub async fn read_page_task_holders(
        &mut self,
        focus: &HolderLookup,
        wire_size: HolderWireSize,
    ) -> Result<PageTaskHolderCapture> {
        validate_native_focus(focus)?;
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        self.select_census_scope(CensusScope::of_request(&focus.origin.as_origin())?);
        let initial = match focus.origin.as_origin().target.shared() {
            Some(server) => context::initial_of_a_server(self, server).await?,
            None => context::initial(self).await?,
        };
        validate_original_context(focus, &initial)?;
        let mut before = self.page_holder_point(focus).await?;
        if !initial.matches_initial(&before.frame) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let checked = before.recheck(focus);
        let captured = if checked.request == PageWaitRequestState::SameStatement
            && checked.wait == PageWaitRelation::OriginalObserved
            && before.task.is_some()
        {
            let population = task_waits::Population {
                frame: ActivityFrame { context: before.frame.context.clone(), records: before.frame.records.clone() },
                tasks: vec![before.task.clone()],
                limited: false,
                unread: before.unread_tasks(),
                refusal: None,
                long_waits_failure: None,
            };
            boxed(|| self.capture_selected_page_wait_targets(population, initial, LookupAdmission::OriginalFocus))
                .await?
        } else {
            self.finish_page_capture(
                ActivityFrame { context: before.frame.context.clone(), records: Vec::new() },
                Vec::new(),
                false,
                initial,
            )
            .await?
        };
        let mut target_state = if before.unread_tasks().is_none() {
            target_state(focus, captured.snapshot.observations.first())
        } else {
            PageWriterTargetState::Unavailable
        };
        let page = captured.snapshot.observations.into_iter().next().map(Box::new);
        let first = before.model_for_page(focus, page.as_deref())?;
        let mut provisional = NativeHolderObservation {
            observed_from: captured.snapshot.observed_from.clone(),
            observed_until: captured.snapshot.observed_until.clone(),
            focus_key: focus.key.clone(),
            target_state,
            page: page.clone(),
            final_target: None,
            before: first.clone(),
            after_task: before.task.clone(),
            after: first,
        };
        let mut optional_sql_failure = None;
        if target_state.is_still_the_page()
            && provisional.before.holder.relation == PageTaskHolderRelation::QualifiedRequest
        {
            let cap = statement_allowance(&provisional, &self.options.budget, wire_size)?;
            optional_sql_failure = self.enrich_holder(&mut before, cap).await?;
        }
        let final_target = match &focus.target {
            Some(target) if target_state == PageWriterTargetState::CurrentMapped => {
                Some(self.recheck_holder_target(focus, target, &captured.guard).await?)
            }
            _ => None,
        };
        if let Some((state, _, _)) = &final_target {
            target_state = *state;
        }
        let after = self.page_holder_point(focus).await?;
        if !captured.guard.0.matches_initial(&after.frame) || before.documented != after.documented {
            return Err(CollectionStop::SourceChanged.error());
        }
        let final_check = after.recheck(focus);
        target_state = final_target_state(target_state, &final_check);
        let final_context = context::read(self, &captured.guard.0).await?;
        if !captured.guard.0.same_source(&final_context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = self.census_scope.native_context(&captured.guard.0.authority, &final_context.authority)?;
        if !chronological(&[
            &context.observed_from,
            &before.frame.context.at,
            &captured.snapshot.observed_until,
            &after.frame.context.at,
            &context.observed_until,
        ]) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if final_target
            .as_ref()
            .is_some_and(|(_, _, at)| !chronological(&[&captured.snapshot.observed_until, at, &after.frame.context.at]))
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut last = after.model(focus)?;
        // Reuse full SQL only for exactly the same native request/statement. A different holder remains a
        // separately identified point with an unavailable SQL payload, never the first holder's text.
        if let (Some(first), Some(last)) = (&before.owner, &mut last.holder.request)
            && first.facts.key == last.key
            && first.facts.statement_identity == last.statement_identity
        {
            let redacted = first.clone().into_redacted_point();
            last.statement = redacted.statement;
            last.statement_maintenance = redacted.statement_maintenance;
        }
        provisional.observed_from = context.observed_from.clone();
        provisional.observed_until = context.observed_until.clone();
        provisional.page = page;
        provisional.final_target = final_target.and_then(|(_, target, observed_at)| {
            target.map(|target| Box::new(PageTaskHolderTargetCheck { observed_at, target: Box::new(target) }))
        });
        provisional.target_state = target_state;
        provisional.before = before.model_for_page(focus, provisional.page.as_deref())?;
        provisional.after = last;
        let waiter = provisional.page.as_ref().and(before.frame.records.first()).map(|waiter| &waiter.unread);
        let holders = [before.unread_of_holder(&provisional.before), after.unread_of_holder(&provisional.after)];
        let unread_counts =
            crate::row::unread_counts([waiter.into_iter().flatten().chain(holders.into_iter().flatten())]);
        provisional.after_task = after.task;
        if !provisional.is_valid() {
            return Err(invalid_data());
        }
        Ok(PageTaskHolderCapture {
            read: NativeHolderRead {
                context,
                observation: provisional,
                unread_tasks: before.unread_holder(),
                unread_counts,
                optional_sql_failure,
            },
            guard: captured.guard,
        })
    }

    async fn page_holder_point(&mut self, focus: &HolderLookup) -> Result<HolderRead> {
        let rows = self
            .io
            .query(
                &sql::point(self.options.identity, self.request_page_server_read_capability),
                vec![
                    SqlParameter::Integer(HOLDER_POINT_ROWS as i64),
                    SqlParameter::Integer(i64::from(focus.task.session_id)),
                    SqlParameter::Integer(i64::from(focus.task.request_id)),
                    SqlParameter::Text(focus.task.task_address.clone()),
                    SqlParameter::Integer(i64::from(focus.task.execution_context_id)),
                    SqlParameter::Integer(self.census_scope.native_parameter()),
                ],
                HOLDER_POINT_ROWS,
            )
            .await
            .map_err(ReadError::into_error)
            .map_err(refused)?;
        let (host, scope) = (&self.host, &self.census_scope);
        HolderRead::decode(&rows, focus, host, self.port, self.options.identity, self.io.engine(), scope)
    }

    async fn enrich_holder(&mut self, point: &mut HolderRead, cap: u32) -> Result<Option<SourceFailure>> {
        let Some(record) = point.owner.as_ref() else { return Ok(None) };
        if cap == 0 {
            point.owner.as_mut().ok_or_else(invalid_data)?.current_sql =
                NativeStatement::Unavailable(PayloadUnavailable::Oversized);
            return Ok(None);
        }
        let key = record.facts.key.clone();
        let mut frame = ActivityFrame { context: point.frame.context.clone(), records: vec![record.clone()] };
        let status = self.enrich(&mut frame, &BTreeSet::from([key]), cap).await?;
        point.owner = frame.records.into_iter().next();
        Ok(match status {
            ActivityDetailStatus::Unavailable { code } => Some(SourceFailure::coded(code, rights::STATE.named)),
            _ => None,
        })
    }

    async fn recheck_holder_target(
        &mut self,
        focus: &HolderLookup,
        original: &MappedPageTarget,
        guard: &PageWaitGuard,
    ) -> Result<(PageWriterTargetState, Option<MappedPageTarget>, String)> {
        let address = PageAddress {
            database: focus.address.database_id,
            file: focus.address.file_id,
            page: focus.address.page_id,
        };
        self.admit_page_headers(&guard.0).await?;
        let rows = self.page_headers(&BTreeSet::from([address]), &guard.0).await?;
        let header = rows.get(&address).ok_or_else(invalid_data)?;
        if !address.matches(&header.header)? {
            return Err(invalid_data());
        }
        let current = mapped_target(&guard.0, header)?;
        Ok((current.state_since(original), Some(current), header.observed_at.clone()))
    }
}

fn validate_native_focus(focus: &HolderLookup) -> Result<()> {
    let origin = focus.origin.as_origin();
    let of_a_database = origin.target.database().is_some();
    // What the page belonged to was compared when the question was made.
    if !focus.address.is_of(&focus.task.resource)
        || !matches!(origin.partition, SourcePartition::InstanceLocal { .. })
        || origin.partition.member().is_none()
        || origin.database_writable.is_some() != of_a_database
        || origin.statement_identity.and_then(RequestLocator::from_identity).is_none()
    {
        return Err(invalid_data());
    }
    crate::sql_time::native_time(&origin.actor.session.generation)?;
    crate::sql_time::native_time(&origin.actor.request.as_ref().ok_or_else(invalid_data)?.generation)?;
    Ok(())
}

fn validate_original_context(focus: &HolderLookup, initial: &context::LookupContext) -> Result<()> {
    initial.authority.require_run()?;
    matches_owner(focus.origin.as_origin(), focus.epoch.as_deref(), &initial.authority)?;
    if !chronological(&[&canonical_time(&focus.original_observed_until)?, &initial.authority.activity.at]) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}

fn target_state(focus: &HolderLookup, page: Option<&NativePageWait>) -> PageWriterTargetState {
    let Some(page) = page else { return PageWriterTargetState::NoLongerObserved };
    let Some(original) = &focus.target else {
        let waited = [&page.before_check, &page.after_check].into_iter().flatten().all(|check| !check.ends_wait());
        return if waited { PageWriterTargetState::NotCompared } else { PageWriterTargetState::NoLongerObserved };
    };
    page.target.as_ref().map_or(PageWriterTargetState::Unavailable, |target| target.state_since(original))
}

fn final_target_state(mapped: PageWriterTargetState, check: &PageWaitRecheck) -> PageWriterTargetState {
    use PageWaitRelation::{Different, NoLongerObserved, OriginalObserved, Unqualified};
    use PageWaitRequestState::{Changed, Missing, SameStatement, Unverified};
    use PageWriterTargetState::{CurrentMapped, NotCompared};
    match (mapped, check.request, check.wait) {
        (CurrentMapped | NotCompared, SameStatement, OriginalObserved) => mapped,
        (CurrentMapped | NotCompared, Missing | Changed, _)
        | (CurrentMapped | NotCompared, SameStatement, Different | NoLongerObserved) => {
            PageWriterTargetState::NoLongerObserved
        }
        (CurrentMapped | NotCompared, _, _)
        | (PageWriterTargetState::NoLongerObserved, Unverified, _)
        | (PageWriterTargetState::NoLongerObserved, SameStatement, OriginalObserved | Unqualified) => {
            PageWriterTargetState::Unavailable
        }
        _ => mapped,
    }
}

fn statement_allowance(
    row: &NativeHolderObservation,
    budget: &CollectionBudget,
    wire_size: HolderWireSize,
) -> Result<u32> {
    let limit = crate::request_work::page_waits::budget::record_limit(budget);
    let size = wire_size(row, limit)?;
    let mapping = row.page.as_ref().and_then(|page| page.target.as_ref());
    let mapping_bytes = mapping
        .map(|target| culprit_model::serialization::json_size(target, limit))
        .transpose()
        .map_err(|_| CollectionStop::ByteLimit.error())?
        .unwrap_or(0);
    let remaining = limit.saturating_sub(size).saturating_sub(mapping_bytes).saturating_sub(ENVELOPE_BYTES);
    // The same SQL may be retained at both bounds. UTF-16 native bytes can expand through JSON escaping.
    Ok((remaining / (JSON_BYTES_PER_UTF16_BYTE * 2)).min(MAX_SQL_BYTES as usize).min(budget.max_sql_bytes as usize)
        as u32)
}

#[cfg(test)]
mod tests;
