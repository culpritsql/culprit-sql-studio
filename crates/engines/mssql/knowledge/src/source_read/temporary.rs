//! SQL Server temporary-space evidence. Cleanup, allocation counters and checked requests
//! remain separate observations. None proves which statement allocated the retained pages.
use super::{MssqlQuestion, operational::distinct_rows};
use crate::{
    operations::transactions::MssqlCleanupHorizon,
    read_sources::activity::TASK_SPACE,
    request_work::task_space::{TaskSpaceObservation, report::TaskSpaceRequest},
};
use culprit_model::{Result, SourceState, locate_error};
use culprit_protocol::source_read::SnapshotReceipts;
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, TelemetryStream,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod report;
mod selection;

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
        read: SnapshotReceipts,
        boundary: &MssqlCleanupHorizon,
        tasks: &[(&DiagnosticEvidenceRef, &TaskSpaceObservation<R>)],
    ) -> Result<Self> {
        if !boundary.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let SnapshotReceipts { basis, basis_context, result, result_context, source_state } = read;
        let observed_tasks =
            u32::try_from(tasks.len()).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
        let checked = selection::checked_contexts(&result, &result_context, observed_tasks, tasks)?;
        let checked_task_context_count = checked.len() as u32;
        let checked_task_contexts = checked.into_iter().take(MAX_TEMPORARY_CHECKED_CONTEXTS).cloned().collect();
        let contributions =
            TemporaryResourceMechanism::ALL.iter().map(|&kind| kind.contribution(&basis, boundary, tasks)).collect();
        let answer = Self {
            basis,
            basis_context,
            result,
            result_context,
            source_state,
            contributions,
            observed_tasks,
            checked_task_context_count,
            checked_task_contexts,
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        let authority = super::authority(MssqlQuestion::TemporarySpaceContributors);
        self.result.follows_local_read(crate::ID, authority, &self.basis, &self.basis_context, &self.result_context)
            && self.basis.stream == TelemetryStream::OperationalSamples
            && self.observed_tasks as usize <= MAX_TEMPORARY_ANSWER_TASKS
            && self.source_population_is_consistent()
            && self.contributions_are_valid()
            && self.task_receipts_are_valid()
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
    fn task_receipts_are_valid(&self) -> bool {
        let allocations = self
            .contributions
            .iter()
            .filter(|contribution| contribution.is_task_allocation())
            .map(TemporaryResourceContribution::evidence);
        self.checked_task_context_count <= self.observed_tasks
            && self.checked_task_contexts.len()
                == (self.checked_task_context_count as usize).min(MAX_TEMPORARY_CHECKED_CONTEXTS)
            && distinct_rows(
                &self.result,
                TASK_SPACE.id,
                self.observed_tasks as usize,
                std::iter::once(self.checked_task_contexts.as_slice()).chain(allocations),
            )
            .is_some()
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis)
            .chain(self.contributions.iter().flat_map(TemporaryResourceContribution::evidence))
            .chain(&self.checked_task_contexts)
    }
}

impl TemporaryResourceContribution {
    fn is_task_allocation(&self) -> bool {
        matches!(
            self.mechanism(),
            TemporaryResourceMechanism::UserAllocations | TemporaryResourceMechanism::InternalAllocations
        )
    }

    fn is_valid_for(&self, answer: &TemporaryResourceAnswer) -> bool {
        let Self::Observed { mechanism, observations, evidence } = self else {
            return self.mechanism() != TemporaryResourceMechanism::CleanupBoundary;
        };
        if matches!(
            mechanism,
            TemporaryResourceMechanism::CleanupBoundary | TemporaryResourceMechanism::VersionProtection
        ) {
            return *observations == 1 && evidence.as_slice() == std::slice::from_ref(&answer.basis);
        }
        self.is_task_allocation()
            && *observations > 0
            && *observations <= answer.observed_tasks
            && evidence.len() == (*observations as usize).min(MAX_TEMPORARY_EVIDENCE_PER_MECHANISM)
    }
}

pub const MAX_TEMPORARY_ANSWER_TASKS: usize = 200;
const MAX_TEMPORARY_EVIDENCE_PER_MECHANISM: usize = 4;
const MAX_TEMPORARY_CHECKED_CONTEXTS: usize = 8;

impl TemporaryResourceMechanism {
    fn observed_allocation<R>(self, row: &TaskSpaceObservation<R>) -> bool {
        let pages = match self {
            Self::UserAllocations => row.user_allocated_pages,
            Self::InternalAllocations => row.internal_allocated_pages,
            _ => return false,
        };
        pages.is_some_and(|pages| pages.get() > 0)
    }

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
            if self.observed_allocation(row) {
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
