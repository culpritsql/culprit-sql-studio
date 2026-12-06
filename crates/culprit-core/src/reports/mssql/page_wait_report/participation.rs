//! Historical participation is bound to the original Activity receipt, not a later request with the same ID.
use super::PageWaitActivityEvidence;
use crate::{Result, SourceState, telemetry::*};
use culprit_model::locate_error;
pub use culprit_mssql::page_wait_blocking::MAX_PAGE_WAIT_BLOCKING_CONTEXTS;
use culprit_mssql::page_wait_blocking::{self, ContextIssue, ReportedOwner};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum PageWaitBlockingIssue {
    FrameUnavailable,
    NativeScopeUnqualified,
    ParallelTaskUnresolved,
    WaitOwnerUnavailable,
    OwnerGenerationUnavailable,
    OwnerContextUnavailable,
    SelfReference,
    MultipleOwnerContexts,
    ContextsLimited,
    ReadIncomplete,
    NativePopulationPartial,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PageWaitActivityReference {
    pub activity: ActivityKey,
    pub statement: Option<NativeIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub evidence: Option<DiagnosticEvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PageWaitBlockingBasis {
    pub source: String,
    pub context: NativeReadContext,
    pub native_epoch: Option<String>,
    pub observed_at: String,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub waiter: PageWaitActivityReference,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PageWaitBlockingContext {
    pub reference: PageWaitActivityReference,
    pub scope: ActivityScopeBasis,
    pub state: String,
    pub command: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PageWaitBlockingParticipation {
    pub basis: Option<PageWaitBlockingBasis>,
    /// The original engine verdict, including untracked owners and missing generations; no pointer interpretation.
    pub reported_owners: Vec<ActivityWaitOwner>,
    pub contexts: Vec<PageWaitBlockingContext>,
    /// Number of positively matched captured contexts, including those withheld by the all-or-none bound.
    pub context_count: u32,
    pub issues: Vec<PageWaitBlockingIssue>,
}

impl PageWaitBlockingParticipation {
    /// Earlier coordinator blockers do not identify owners of a later native task wait.
    pub fn task_unresolved() -> Self {
        Self { issues: vec![PageWaitBlockingIssue::ParallelTaskUnresolved], ..Self::unavailable() }
    }

    pub fn unavailable() -> Self {
        Self {
            basis: None,
            reported_owners: vec![],
            contexts: vec![],
            context_count: 0,
            issues: vec![PageWaitBlockingIssue::FrameUnavailable],
        }
    }

    /// Secondary immutable rows only; the original waiter already has its own admitted parent receipt.
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.contexts.iter().filter_map(|context| context.reference.evidence.as_ref())
    }
}

impl ActivityWaitFocusResult {
    pub fn blocking_contexts_from_originals(
        &self,
        source: &CollectionDescription,
        row: &TelemetryRecord,
        frame: &ActivityFrameEvidence<'_>,
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        let page = row
            .operational()
            .and_then(|row| row.body.page_wait())
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let participation = page_wait_blocking_participation(source, page, &self.focus.participant, frame)?;
        Ok(participation.references().cloned().collect())
    }
}

pub fn page_wait_blocking_participation(
    source: &CollectionDescription,
    page: &PageWaitObservation,
    original: &ActivityRequestFocus,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<PageWaitBlockingParticipation> {
    validate_source_binding(source, page, original, frame)?;
    let Some(parent) = frame.row(&original.original.key) else {
        if frame.read_complete() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let mut unavailable = PageWaitBlockingParticipation::unavailable();
        unavailable.issues.push(PageWaitBlockingIssue::ReadIncomplete);
        return Ok(unavailable);
    };
    let native = frame.native();
    let mut participation = PageWaitBlockingParticipation {
        basis: Some(PageWaitBlockingBasis {
            source: frame.source().source.clone(),
            context: frame.context(),
            native_epoch: native.epoch.clone(),
            observed_at: native.at.clone(),
            source_state: native.coverage.state,
            read_complete: frame.read_complete(),
            waiter: reference(parent),
        }),
        reported_owners: vec![],
        contexts: vec![],
        context_count: 0,
        issues: vec![],
    };
    if !frame.read_complete() {
        participation.issues.push(PageWaitBlockingIssue::ReadIncomplete);
    }
    if !native.coverage.complete_scope {
        participation.issues.push(PageWaitBlockingIssue::NativePopulationPartial);
    }
    if page.task_wait.is_some() {
        participation.issues.push(PageWaitBlockingIssue::ParallelTaskUnresolved);
        return Ok(participation);
    }
    participation.reported_owners =
        parent.observation.wait.as_ref().map(|wait| wait.owners.clone()).unwrap_or_default();
    if !frame.context().has_qualified_local_owner() || native.epoch.is_none() {
        participation.issues.push(PageWaitBlockingIssue::NativeScopeUnqualified);
        return Ok(participation);
    }
    if parent.observation.blocking_status != ActivityBlockingStatus::Known {
        participation.issues.push(PageWaitBlockingIssue::WaitOwnerUnavailable);
        return Ok(participation);
    }
    add_contexts(&mut participation, parent.observation, frame);
    Ok(participation)
}

fn validate_source_binding(
    source: &CollectionDescription,
    page: &PageWaitObservation,
    original: &ActivityRequestFocus,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<()> {
    PageWaitActivityEvidence::Focused { source, original, frame }.validate()?;
    if !source
        .observation
        .snapshot()
        .is_some_and(|snapshot| snapshot.accepts(TelemetryStream::OperationalSamples, &page.source))
        || !crate::telemetry::page_wait_fits_source(page, source)
        || ObservationBounds::new(&original.original_observed_at, &page.observed_from).is_none()
        || matches!(
            &source.observation,
            SourceObservation::Snapshot {
                header: None,
                scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
                ..
            } if !result.accepts_observation(page)
        )
        || page.request.key != original.original.key
        || page.request.statement_identity.as_ref() != Some(&original.statement_identity)
        || page.task_wait.is_none()
            && !original.original.wait.as_ref().is_some_and(|wait| {
                wait.identified_resources.contains(&page.resource)
                    && wait.native_type.as_deref()
                        == page.request.wait.as_ref().and_then(|wait| wait.native_type.as_deref())
            })
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(())
}

fn add_contexts(
    participation: &mut PageWaitBlockingParticipation,
    waiter: &ActivityObservation,
    frame: &ActivityFrameEvidence<'_>,
) {
    let owners = participation.reported_owners.iter().map(|owner| match owner {
        ActivityWaitOwner::Session { generation: None, .. } => ReportedOwner::MissingGeneration,
        owner => owner.session().map_or(ReportedOwner::Unavailable, ReportedOwner::Session),
    });
    let selected = page_wait_blocking::select_contexts(
        &waiter.key.session,
        owners,
        |session| frame.session_rows(session).collect(),
        |row| row.observation.key.request.is_some(),
    );
    participation.context_count = selected.count;
    participation.contexts = selected
        .rows
        .into_iter()
        .map(|row| PageWaitBlockingContext {
            reference: reference(row),
            scope: row.observation.scope,
            state: row.observation.state.clone(),
            command: row.observation.command.clone(),
        })
        .collect();
    participation.issues.extend(selected.issues.into_iter().map(|issue| match issue {
        ContextIssue::WaitOwnerUnavailable => PageWaitBlockingIssue::WaitOwnerUnavailable,
        ContextIssue::OwnerGenerationUnavailable => PageWaitBlockingIssue::OwnerGenerationUnavailable,
        ContextIssue::OwnerContextUnavailable => PageWaitBlockingIssue::OwnerContextUnavailable,
        ContextIssue::SelfReference => PageWaitBlockingIssue::SelfReference,
        ContextIssue::MultipleOwnerContexts => PageWaitBlockingIssue::MultipleOwnerContexts,
        ContextIssue::ContextsLimited => PageWaitBlockingIssue::ContextsLimited,
    }));
}

fn reference(row: ActivityFrameRow<'_>) -> PageWaitActivityReference {
    PageWaitActivityReference {
        activity: row.observation.key.clone(),
        statement: row.observation.statement_identity.clone(),
        evidence: row.reference.cloned(),
    }
}

#[cfg(test)]
mod tests;
