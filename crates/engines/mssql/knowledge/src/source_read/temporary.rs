//! SQL Server temporary-space evidence. Cleanup, allocation counters and checked requests
//! remain separate observations. None proves which statement allocated the retained pages.
use crate::{
    operations::transactions::MssqlCleanupHorizon,
    request_work::task_space::{
        TaskSpaceObservation,
        report::{TaskSpaceRequest, checked_request, refused_sessions},
    },
};
use culprit_model::{ObservationBounds, Result, SourceState, locate_error};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext,
    TelemetryStream,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod report;
pub use report::TemporaryResourceExplanation;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum TemporaryResourceMechanism {
    UserAllocations,
    InternalAllocations,
    CleanupBoundary,
    VersionProtection,
    VersionGeneration,
    SpillOrEstimate,
    ConcurrentReservations,
    DataCapacity,
    LogCapacity,
    AllocationLatch,
    PhysicalIo,
}
impl TemporaryResourceMechanism {
    pub const ALL: &'static [Self] = &[
        Self::UserAllocations,
        Self::InternalAllocations,
        Self::CleanupBoundary,
        Self::VersionProtection,
        Self::VersionGeneration,
        Self::SpillOrEstimate,
        Self::ConcurrentReservations,
        Self::DataCapacity,
        Self::LogCapacity,
        Self::AllocationLatch,
        Self::PhysicalIo,
    ];
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum TemporaryResourceContribution {
    /// Original native facts are present. This says neither that they are harmful nor that they caused a wait.
    Observed {
        mechanism: TemporaryResourceMechanism,
        observations: u32,
        /// Bounded exact receipt prefix; all original rows remain independently retained.
        evidence: Vec<DiagnosticEvidenceRef>,
    },
    Unresolved {
        mechanism: TemporaryResourceMechanism,
    },
}
impl TemporaryResourceContribution {
    pub fn mechanism(&self) -> TemporaryResourceMechanism {
        match self {
            Self::Observed { mechanism, .. } | Self::Unresolved { mechanism } => *mechanism,
        }
    }
    pub fn evidence(&self) -> &[DiagnosticEvidenceRef] {
        match self {
            Self::Observed { evidence, .. } => evidence,
            Self::Unresolved { .. } => &[],
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TemporaryResourceAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    /// Native source coverage, independent of how many competing mechanisms remain unresolved.
    pub source_state: SourceState,
    pub contributions: Vec<TemporaryResourceContribution>,
    /// Only these exact retained task rows have checked request/statement generations. Other allocation
    /// counters remain useful native context without an allocating-query or transaction attribution.
    pub observed_tasks: u32,
    pub checked_task_context_count: u32,
    pub checked_task_contexts: Vec<DiagnosticEvidenceRef>,
}
impl TemporaryResourceAnswer {
    /// Interpret authenticated original receipts after the host has checked the exact full result roster.
    pub fn from_tasks<R: TaskSpaceRequest>(
        basis: &DiagnosticEvidenceRef,
        basis_context: NativeReadContext,
        boundary: &MssqlCleanupHorizon,
        result: &DiagnosticCaptureRef,
        result_context: &NativeReadContext,
        source_state: SourceState,
        tasks: &[(&DiagnosticEvidenceRef, &TaskSpaceObservation<R>)],
    ) -> Result<Self> {
        if tasks.len() > MAX_TEMPORARY_ANSWER_TASKS || !boundary.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut keys = BTreeSet::new();
        let bounds = ObservationBounds::new(&result_context.observed_from, &result_context.observed_until)
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        for (ordinal, (receipt, task)) in tasks.iter().enumerate() {
            if !receipt.is_valid()
                || receipt.stream != TelemetryStream::OperationalSamples
                || receipt.capture_ref() != *result
                || receipt.row_ordinal != ordinal as u32
                || !task.is_valid()
                || !task.within_bounds(&bounds)
                || !keys.insert(&task.task)
            {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        let refused = refused_sessions(tasks.iter().filter_map(|(_, row)| row.request.as_ref()))?;
        let mut checked_task_contexts = Vec::new();
        let mut checked_task_context_count = 0;
        for (receipt, row) in tasks {
            let Some(request) = checked_request(row, &refused) else { continue };
            let Some(statement) = row.statement_identity.as_ref() else { continue };
            if request.statement_identity() == Some(statement)
                && result_context.request_key(request.key(), statement).is_some()
            {
                checked_task_context_count += 1;
                if checked_task_contexts.len() < MAX_TEMPORARY_CHECKED_CONTEXTS {
                    checked_task_contexts.push((*receipt).clone());
                }
            }
        }
        let contributions =
            TemporaryResourceMechanism::ALL.iter().map(|&kind| kind.contribution(basis, boundary, tasks)).collect();
        let answer = Self {
            basis: basis.clone(),
            basis_context,
            result: result.clone(),
            result_context: result_context.clone(),
            source_state,
            contributions,
            observed_tasks: tasks.len() as u32,
            checked_task_context_count,
            checked_task_contexts,
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        let Ok(execution) = LocalResourceReadScope::from_context(&self.result_context) else { return false };
        self.result_context.target.engine() == crate::ID
            && self.basis.is_valid()
            && self.basis.stream == TelemetryStream::OperationalSamples
            && self.result.is_valid()
            && self.result.capture != self.basis.capture
            && self.result.source_scope_id != self.basis.source_scope_id
            && execution.matches_original_context(&self.basis_context)
            && ObservationBounds::new(&self.basis_context.observed_until, &self.result_context.observed_from).is_some()
            && self.observed_tasks as usize <= MAX_TEMPORARY_ANSWER_TASKS
            && self.source_population_is_consistent()
            && self.contributions_are_valid()
            && self.checked_contexts_are_valid()
    }
    fn source_population_is_consistent(&self) -> bool {
        match self.source_state {
            SourceState::Collected => self.observed_tasks > 0,
            SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => self.observed_tasks == 0,
            SourceState::Partial => true,
        }
    }
    fn contributions_are_valid(&self) -> bool {
        let mut kinds = BTreeSet::new();
        self.contributions.len() == TemporaryResourceMechanism::ALL.len()
            && self
                .contributions
                .iter()
                .all(|contribution| kinds.insert(contribution.mechanism()) && contribution.is_valid_for(self))
    }
    fn checked_contexts_are_valid(&self) -> bool {
        let mut references = BTreeSet::new();
        self.checked_task_context_count <= self.observed_tasks
            && self.checked_task_contexts.len()
                == (self.checked_task_context_count as usize).min(MAX_TEMPORARY_CHECKED_CONTEXTS)
            && self.checked_task_contexts.iter().all(|reference| {
                self.task_reference_is_valid(reference) && reference.key().is_ok_and(|key| references.insert(key))
            })
    }
    fn task_reference_is_valid(&self, reference: &DiagnosticEvidenceRef) -> bool {
        reference.is_valid()
            && reference.capture_ref() == self.result
            && reference.stream == TelemetryStream::OperationalSamples
            && reference.row_ordinal < self.observed_tasks
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis)
            .chain(self.contributions.iter().flat_map(TemporaryResourceContribution::evidence))
            .chain(&self.checked_task_contexts)
    }
}

impl TemporaryResourceContribution {
    fn is_valid_for(&self, answer: &TemporaryResourceAnswer) -> bool {
        let Self::Observed { mechanism, observations, evidence } = self else {
            return self.mechanism() != TemporaryResourceMechanism::CleanupBoundary;
        };
        let boundary = matches!(
            mechanism,
            TemporaryResourceMechanism::CleanupBoundary | TemporaryResourceMechanism::VersionProtection
        );
        let allowed = boundary
            || matches!(
                mechanism,
                TemporaryResourceMechanism::UserAllocations | TemporaryResourceMechanism::InternalAllocations
            );
        let maximum = if boundary { 1 } else { answer.observed_tasks };
        let mut references = BTreeSet::new();
        allowed
            && *observations > 0
            && *observations <= maximum
            && evidence.len() == (*observations as usize).min(MAX_TEMPORARY_EVIDENCE_PER_MECHANISM)
            && evidence.iter().all(|reference| {
                reference.is_valid()
                    && if boundary { reference == &answer.basis } else { answer.task_reference_is_valid(reference) }
            })
            && evidence.iter().all(|reference| reference.key().is_ok_and(|key| references.insert(key)))
    }
}

pub const MAX_TEMPORARY_ANSWER_TASKS: usize = 200;
const MAX_TEMPORARY_EVIDENCE_PER_MECHANISM: usize = 4;
const MAX_TEMPORARY_CHECKED_CONTEXTS: usize = 8;

impl TemporaryResourceMechanism {
    fn contribution<R>(
        self,
        basis: &DiagnosticEvidenceRef,
        boundary: &MssqlCleanupHorizon,
        tasks: &[(&DiagnosticEvidenceRef, &TaskSpaceObservation<R>)],
    ) -> TemporaryResourceContribution {
        let boundary_evidence = match self {
            Self::CleanupBoundary => true,
            // A logged transaction alone does not establish a row-version protector.
            Self::VersionProtection => boundary
                .oldest_confirmed
                .as_deref()
                .is_some_and(|row| row.row_version_participant && row.snapshot_isolation == Some(true)),
            _ => false,
        };
        if boundary_evidence {
            return TemporaryResourceContribution::Observed {
                mechanism: self,
                observations: 1,
                evidence: vec![basis.clone()],
            };
        }
        let mut evidence = Vec::new();
        let mut observations = 0;
        for (reference, row) in tasks {
            let pages = match self {
                Self::UserAllocations => &row.user_allocated_pages,
                Self::InternalAllocations => &row.internal_allocated_pages,
                _ => break,
            };
            if pages.as_deref().is_some_and(|value| value.parse::<u64>().is_ok_and(|pages| pages > 0)) {
                observations += 1;
                if evidence.len() < MAX_TEMPORARY_EVIDENCE_PER_MECHANISM {
                    evidence.push((*reference).clone());
                }
            }
        }
        if observations == 0 {
            TemporaryResourceContribution::Unresolved { mechanism: self }
        } else {
            TemporaryResourceContribution::Observed { mechanism: self, observations, evidence }
        }
    }
}
