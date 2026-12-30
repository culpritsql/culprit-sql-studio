//! Separately admitted, original-roster investigation. Ordinary page collection never calls this reader.
mod declared;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod plan;
pub mod sql;
pub use declared::PageWaitWriters;

use super::focus::Otherwise;
use super::*;
use crate::activity::MssqlActivityPoint;
use crate::activity::reads::held::participants::{self as requests, Check, RequestState};
use crate::activity::reads::held::{ActivityRecord, RequestLocator};
use crate::query_store::reads::payload::Payload;
use crate::request_work::original::redact_showplan_payload_in;
use crate::request_work::page_waits::writers::{
    MAX_PAGE_WAIT_WRITER_CANDIDATES, NativeWriterObservation, PageWaitWriterCandidate as WriterCandidate,
    PageWaitWriterRequest, WriterLookup, WriterRead, WriterWireSize,
};
use culprit_model::plan::digest;

use crate::request_work::page_waits::budget::{record_limit, writer_record_limit};
const PROOF_BYTES_PER_CANDIDATE: usize = 4096;
const JSON_BYTES_PER_UTF16_BYTE: usize = 3;

pub struct PageWaitWriterCapture {
    pub read: WriterRead,
    pub guard: PageWaitGuard,
}

struct RequestPoint {
    check: Check,
    record: Option<ActivityRecord>,
}

#[derive(Clone, Copy)]
pub struct PayloadAllowance {
    pub statement: usize,
    pub plan: usize,
}

impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn read_page_wait_writers(
        &mut self,
        focus: &WriterLookup,
        wire_size: WriterWireSize,
    ) -> Result<PageWaitWriterCapture> {
        validate_native_selectors(focus)?;
        let (captured, _) = self.follow_page_wait(&focus.waiter, None, Otherwise::Stop).await?;
        let context = NativeReadContext {
            target: captured.collection_target(),
            partition: captured.source_partition()?,
            observed_from: captured.snapshot.observed_from.clone(),
            observed_until: captured.snapshot.observed_until.clone(),
            database_writable: captured.context.writable,
        };
        let mut unread: Vec<_> = captured.unread_counts.into_iter().map(|count| count.column).collect();
        let mut observation = NativeWriterObservation {
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            focus_key: focus.key.clone(),
            target_state: initial_target_state(focus, captured.snapshot.observations.first()),
            page: captured.snapshot.observations.into_iter().next().map(Box::new),
            candidates: focus.candidates.iter().map(unverified).collect(),
        };
        if observation.target_state != PageWriterTargetState::CurrentMapped {
            return finish(context, observation, unread, captured.guard);
        }

        let before = self.writer_requests(focus, true).await?;
        populate_requests(focus, &before, &mut observation)?;
        unread.extend(before.values().filter_map(|point| point.record.as_ref()).flat_map(|row| row.unread.clone()));
        let waiter = before.get(&focus.candidates.len()).ok_or_else(invalid_data)?;
        let checked = waiter.check.recheck_wait_lookup(&focus.waiter);
        if checked.request != PageWaitRequestState::SameStatement || checked.wait != PageWaitRelation::OriginalObserved
        {
            observation.target_state = PageWriterTargetState::NoLongerObserved;
            observation.page = None;
            let final_context = context::read(self, &captured.guard.0).await?;
            if !captured.guard.0.same_source(&final_context) {
                return Err(CollectionStop::SourceChanged.error());
            }
            let context = captured.guard.0.authority.completed(&final_context.authority)?;
            if !chronological(&[&observation.observed_until, &waiter.check.at, &context.observed_until]) {
                return Err(CollectionStop::SourceChanged.error());
            }
            observation.observed_until = context.observed_until.clone();
            return finish(context, observation, unread, captured.guard);
        }
        // Size metadata once, then share the remaining SQL/XML allowance across the complete roster.
        // A native plan which does not fit is unavailable, never truncated into a binding verdict.
        let cap = payload_allowance(&observation, &self.options.budget, wire_size)?;
        if cap.statement == 0 || cap.plan == 0 {
            for candidate in &mut observation.candidates {
                if let Some(request) = &mut candidate.request {
                    request.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
                    request.statement_maintenance = None;
                }
                candidate.plan = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
            }
        }
        if cap.statement > 0 && cap.plan > 0 && before.values().any(|point| point.record.is_some()) {
            self.admit_page_headers(&captured.guard.0).await?;
        }
        let payloads = self.writer_payloads(focus, &before, cap).await?;
        let after = self.writer_requests(focus, false).await?;
        qualify_candidates(focus, &context, &before, &after, payloads, &mut observation, self.io.engine())?;

        // The current mapping and the original waiter must still be observed AFTER the selected plan reads.
        // Rechecking only the source process would attach contemporary writers to a vanished older wait.
        let address = PageAddress {
            database: focus.address.database_id,
            file: focus.address.file_id,
            page: focus.address.page_id,
        };
        self.admit_page_headers(&captured.guard.0).await?;
        let headers = self.page_headers(&BTreeSet::from([address]), &captured.guard.0).await?;
        let header = headers.get(&address).ok_or_else(invalid_data)?;
        // Echoed selector coordinates do not authenticate the independently decoded native header.
        if !address.matches(&header.header)? {
            return Err(invalid_data());
        }
        let final_context = context::read(self, &captured.guard.0).await?;
        if !captured.guard.0.same_source(&final_context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = captured.guard.0.authority.completed(&final_context.authority)?;
        let waiter = after.get(&focus.candidates.len()).ok_or_else(invalid_data)?;
        let checked = waiter.check.recheck_wait_lookup(&focus.waiter);
        if !chronological(&[
            &observation.observed_until,
            &waiter.check.at,
            &header.observed_at,
            &context.observed_until,
        ]) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let current_target = mapped_target(&captured.guard.0, header)?;
        if checked.request != PageWaitRequestState::SameStatement || checked.wait != PageWaitRelation::OriginalObserved
        {
            observation.target_state = PageWriterTargetState::NoLongerObserved;
        } else {
            observation.target_state = target_state(focus, &current_target);
        }
        observation.observed_until = context.observed_until.clone();
        if observation.target_state == PageWriterTargetState::CurrentMapped {
            let page = observation.page.as_mut().ok_or_else(invalid_data)?;
            page.after_check = Some(checked);
            page.observed_until = header.observed_at.clone();
            page.target = Some(Box::new(current_target));
            // Extending the waiter check does not renew its earlier optional plan link. Preserve that link
            // only when the same native plan also agrees across the selected-writer read window.
            let first_waiter = before.get(&focus.candidates.len()).ok_or_else(invalid_data)?;
            let guarded_plan = first_waiter.check.identities(&waiter.check).and_then(|(_, plan)| plan);
            page.plan_identity = page.plan_identity.take().filter(|original| guarded_plan.as_ref() == Some(original));
        } else {
            observation.page = None;
            for candidate in &mut observation.candidates {
                candidate.relation = PageWriterRelation::Unavailable;
                candidate.binding = None;
            }
        }
        finish(context, observation, unread, captured.guard)
    }

    async fn writer_requests(
        &mut self,
        focus: &WriterLookup,
        include_metadata: bool,
    ) -> Result<BTreeMap<usize, RequestPoint>> {
        let mut keys =
            focus.candidates.iter().enumerate().map(|(index, candidate)| (index, &candidate.key)).collect::<Vec<_>>();
        keys.push((keys.len(), focus.waiter.origin.as_origin().actor));
        let query = sql::requests(include_metadata, self.request_page_server_read_capability);
        let rows = self
            .io
            .query(&query, vec![SqlParameter::Text(requests::selector_keys(&keys)?)], keys.len())
            .await
            .map_err(ReadError::into_error)?;
        if rows.len() != keys.len() {
            return Err(invalid_data());
        }
        let mut points = BTreeMap::new();
        for row in &rows {
            let check = Check::decode(row)?;
            if check.ordinal >= keys.len() {
                return Err(invalid_data());
            }
            let record = if include_metadata
                && check.ordinal < focus.candidates.len()
                && check.selector_state(
                    &focus.candidates[check.ordinal].key,
                    &focus.candidates[check.ordinal].statement_identity,
                ) == RequestState::SameStatement
            {
                crate::activity::reads::held::rows::request(row, self.io.engine())?
            } else {
                None
            };
            if points.insert(check.ordinal, RequestPoint { check, record }).is_some() {
                return Err(invalid_data());
            }
        }
        Ok(points)
    }

    async fn writer_payloads(
        &mut self,
        focus: &WriterLookup,
        before: &BTreeMap<usize, RequestPoint>,
        cap: PayloadAllowance,
    ) -> Result<BTreeMap<usize, (Payload, Payload)>> {
        let selectors = sql::payload_selectors(focus, before)?;
        if selectors.is_empty() || cap.statement == 0 || cap.plan == 0 {
            return Ok(BTreeMap::new());
        }
        let rows = self
            .io
            .query(
                &sql::payloads(),
                vec![
                    SqlParameter::Text(selectors),
                    SqlParameter::Integer(cap.statement as i64),
                    SqlParameter::Integer(cap.plan as i64),
                ],
                focus.candidates.len(),
            )
            .await
            .map_err(ReadError::into_error)?;
        let expected = focus
            .candidates
            .iter()
            .enumerate()
            .filter(|(ordinal, _)| {
                before.get(ordinal).is_some_and(|point| {
                    point.record.is_some() && point.check.identities(&point.check).and_then(|(_, plan)| plan).is_some()
                })
            })
            .count();
        if rows.len() != expected {
            return Err(invalid_data());
        }
        let mut payloads = BTreeMap::new();
        for row in &rows {
            let ordinal = crate::row::code::<usize>(row, "ordinal")?;
            let expected = before.get(&ordinal).filter(|point| point.record.is_some()).ok_or_else(invalid_data)?;
            if ordinal >= focus.candidates.len()
                || expected.check.identities(&expected.check).and_then(|(_, plan)| plan).is_none()
            {
                return Err(invalid_data());
            }
            let bodies = crate::activity::reads::held::participants::payloads::decode(row, cap.statement, cap.plan)?;
            let (statement, plan) = (bodies.statement, bodies.plan);
            if payloads.insert(ordinal, (statement, plan)).is_some() {
                return Err(invalid_data());
            }
        }
        Ok(payloads)
    }
}

fn validate_native_selectors(focus: &WriterLookup) -> Result<()> {
    if !(1..=MAX_PAGE_WAIT_WRITER_CANDIDATES).contains(&focus.candidates.len())
        || !focus.address.matches_focused_target(&focus.waiter.resource, &focus.target)
    {
        return Err(invalid_data());
    }
    for candidate in &focus.candidates {
        let request = candidate.key.request.as_ref().ok_or_else(invalid_data)?;
        for id in [&candidate.key.session.id, &request.id] {
            let native = id.parse::<u32>().map_err(|_| invalid_data())?;
            if native.to_string() != *id || native > i32::MAX as u32 {
                return Err(invalid_data());
            }
        }
        crate::sql_time::native_time(&candidate.key.session.generation)?;
        crate::sql_time::native_time(&request.generation)?;
        let locator = RequestLocator::from_identity(&candidate.statement_identity).ok_or_else(invalid_data)?;
        if u32::try_from(locator.database).ok() != Some(focus.address.database_id) {
            return Err(invalid_data());
        }
    }
    Ok(())
}

fn initial_target_state(focus: &WriterLookup, page: Option<&NativePageWait>) -> PageWriterTargetState {
    let Some(page) = page else { return PageWriterTargetState::NoLongerObserved };
    if page.resolution != PageWaitResolution::ObservedAtBothBounds {
        return PageWriterTargetState::Unavailable;
    }
    if !page.continues(focus.waiter.origin.as_origin().work()) {
        return PageWriterTargetState::Unavailable;
    }
    if [&page.before_check, &page.after_check].into_iter().any(|check| {
        !check.as_ref().is_some_and(|check| {
            check.request == PageWaitRequestState::SameStatement && check.wait == PageWaitRelation::OriginalObserved
        })
    }) {
        return PageWriterTargetState::NoLongerObserved;
    }
    page.target.as_deref().map_or(PageWriterTargetState::Unavailable, |target| target_state(focus, target))
}

fn target_state(focus: &WriterLookup, target: &MappedPageTarget) -> PageWriterTargetState {
    match target.writer_target_key() {
        Err(_) => PageWriterTargetState::Unavailable,
        Ok(current) if Some(&current) != focus.target.writer_target_key().ok().as_ref() => {
            PageWriterTargetState::ChangedTarget
        }
        Ok(_) => PageWriterTargetState::CurrentMapped,
    }
}

pub fn unverified(original: &PageWaitWriterRequest) -> WriterCandidate<MssqlActivityPoint> {
    WriterCandidate {
        parent: original.parent.clone(),
        request_state: PageWaitRequestState::Unverified,
        request: None,
        plan_identity: None,
        plan: unavailable(),
        relation: PageWriterRelation::Unavailable,
        binding: None,
    }
}
fn unavailable() -> DefinitionPayload {
    DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
}
fn request_state(state: RequestState) -> PageWaitRequestState {
    match state {
        RequestState::SameStatement => PageWaitRequestState::SameStatement,
        RequestState::Missing => PageWaitRequestState::Missing,
        RequestState::Changed => PageWaitRequestState::Changed,
        RequestState::Unverified => PageWaitRequestState::Unverified,
    }
}

fn populate_requests(
    focus: &WriterLookup,
    before: &BTreeMap<usize, RequestPoint>,
    observation: &mut NativeWriterObservation,
) -> Result<()> {
    for (index, (selected, current)) in focus.candidates.iter().zip(&mut observation.candidates).enumerate() {
        let point = before.get(&index).ok_or_else(invalid_data)?;
        current.request_state = request_state(point.check.selector_state(&selected.key, &selected.statement_identity));
        current.request = point.record.as_ref().map(|record| record.clone().into_redacted_point());
    }
    Ok(())
}

pub fn payload_allowance(
    observation: &NativeWriterObservation,
    budget: &CollectionBudget,
    wire_size: WriterWireSize,
) -> Result<PayloadAllowance> {
    let metadata = wire_size(observation, record_limit(budget))?;
    let remaining = writer_record_limit(budget)
        .saturating_sub(metadata)
        .saturating_sub(observation.candidates.len() * PROOF_BYTES_PER_CANDIDATE);
    let shared = remaining / (observation.candidates.len() * 2 * JSON_BYTES_PER_UTF16_BYTE);
    Ok(PayloadAllowance {
        statement: shared.min(budget.max_sql_bytes as usize),
        plan: shared.min(budget.max_plan_bytes as usize),
    })
}

fn qualify_candidates(
    focus: &WriterLookup,
    context: &NativeReadContext,
    before: &BTreeMap<usize, RequestPoint>,
    after: &BTreeMap<usize, RequestPoint>,
    mut payloads: BTreeMap<usize, (Payload, Payload)>,
    observation: &mut NativeWriterObservation,
    engine: culprit_model::Engine,
) -> Result<()> {
    for (index, (original, current)) in focus.candidates.iter().zip(&mut observation.candidates).enumerate() {
        let first = before.get(&index).ok_or_else(invalid_data)?;
        let last = after.get(&index).ok_or_else(invalid_data)?;
        if !chronological(&[&context.observed_until, &first.check.at, &last.check.at]) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let state = last.check.selector_state(&original.key, &original.statement_identity);
        if state != RequestState::SameStatement {
            current.request_state = request_state(state);
            current.request = None;
            continue;
        }
        if current.request.is_none() {
            continue;
        }
        let Some((_, Some(plan_identity))) = first.check.identities(&last.check) else { continue };
        let Some((statement, xml)) = payloads.remove(&index) else { continue };
        let request = current.request.as_mut().ok_or_else(invalid_data)?;
        (request.statement, request.statement_maintenance) = match &statement {
            Payload::Text(raw) => (
                DefinitionPayload::sql_with_grammar(raw, engine.grammar()),
                Some(culprit_model::StatementMaintenance::classify_for_grammar(raw, engine.grammar())),
            ),
            Payload::Unavailable(reason) => (DefinitionPayload::Unavailable { reason: *reason }, None),
        };
        current.plan = match &xml {
            Payload::Text(raw) => redact_showplan_payload_in(raw, engine.grammar()),
            Payload::Unavailable(reason) => DefinitionPayload::Unavailable { reason: *reason },
        };
        let (Some(statement), Some(xml)) = (statement.text(), xml.text()) else { continue };
        let access = plan::classify(xml, statement, &focus.target, context)?;
        current.plan_identity = Some(plan_identity);
        if !current.plan.is_available()
            || !current.request.as_ref().is_some_and(|request| request.statement.is_available())
        {
            current.plan_identity = None;
            continue;
        }
        current.relation = access.relation;
        if !access.writes.is_empty() {
            current.binding = Some(MssqlPageWritePlanProof::new(
                &focus.target,
                current,
                digest(xml.as_bytes()),
                digest(statement.as_bytes()),
                access.writes,
            )?);
        }
    }
    Ok(())
}

fn finish(
    context: NativeReadContext,
    observation: NativeWriterObservation,
    unread: Vec<String>,
    guard: PageWaitGuard,
) -> Result<PageWaitWriterCapture> {
    if !observation.is_valid() {
        return Err(invalid_data());
    }
    let unread_counts = crate::row::unread_counts([&unread]);
    Ok(PageWaitWriterCapture { read: WriterRead { context, observation, unread_counts }, guard })
}

#[cfg(test)]
mod tests;
