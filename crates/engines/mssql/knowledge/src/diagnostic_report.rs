//! SQL Server’s focused diagnostic answers retain the exact page, participant and memory receipts.
//! A writer or holder is never inferred from an unrelated observation with a similar name.
mod focused;
mod page_waits;

use crate::{
    diagnostic_signal::MssqlDiagnosticSignal as Signal,
    operations::compiler_receipts::CompilationAdmissionReport,
    request_work::{memory::receipts::GrantReceipts, page_waits::writers::MAX_PAGE_WAIT_WRITER_CANDIDATES},
    source_read::named_statement::NamedStatement,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, DiagnosticInputs, MAX_DIAGNOSTIC_INPUTS, NativeRecordIdentity, TelemetryStream,
    diagnostic_revision::NativeAnswer, own_focus::OwnAnswer,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlDiagnosticReport {
    PageWait {
        observation: DiagnosticEvidenceRef,
        blocking_contexts: Vec<DiagnosticEvidenceRef>,
        /// The wait was already over, so this only says what the page belonged to by then.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        #[ts(as = "Option<bool>", optional)]
        after_wait: bool,
    },
    PageWaitWriters {
        observation: DiagnosticEvidenceRef,
        page: Box<DiagnosticEvidenceRef>,
        candidates: Vec<DiagnosticEvidenceRef>,
        blocking_contexts: Vec<DiagnosticEvidenceRef>,
    },
    PageTaskHolders {
        observation: DiagnosticEvidenceRef,
        page: Box<DiagnosticEvidenceRef>,
        parent: Box<DiagnosticEvidenceRef>,
    },
    RequestMemory {
        observation: DiagnosticEvidenceRef,
        peers: Vec<DiagnosticEvidenceRef>,
        /// Whose plans can say what needs the memory: the statement that waits, and those with the largest reservations.
        statements: Vec<NamedStatement>,
    },
    CompilationAdmission {
        report: Box<CompilationAdmissionReport>,
    },
}

impl OwnAnswer for MssqlDiagnosticReport {
    type Signal = Signal;

    fn answers(&self, signal: &Signal) -> bool {
        matches!(
            (self, signal),
            (Self::PageWait { .. } | Self::PageWaitWriters { .. }, Signal::PageWait { .. })
                | (Self::PageTaskHolders { .. }, Signal::PageTaskWait { .. })
                | (Self::RequestMemory { .. }, Signal::RequestMemory { .. })
                | (Self::CompilationAdmission { .. }, Signal::CompilationAdmission { .. })
        )
    }

    /// Whoever writes to a page is looked for next, if the read found it while somebody waited for it.
    fn leads_on_from(&self) -> Option<&DiagnosticEvidenceRef> {
        if let Self::PageWait { observation, after_wait: false, .. } = self { Some(observation) } else { None }
    }

    /// The writers of a page don't say who blocked those who waited for it. The answer about the page did.
    fn following(mut self, earlier: &Self) -> Self {
        if let Self::PageWaitWriters { blocking_contexts, .. } = &mut self
            && let Self::PageWait { blocking_contexts: known, .. }
            | Self::PageWaitWriters { blocking_contexts: known, .. } = earlier
        {
            blocking_contexts.clone_from(known);
        }
        self
    }
}

impl NativeAnswer for MssqlDiagnosticReport {
    fn inputs(&self) -> DiagnosticInputs<'_> {
        match self {
            Self::PageWait { observation, blocking_contexts, .. } => {
                DiagnosticInputs::from_observation(observation, blocking_contexts)
            }
            Self::PageWaitWriters { observation, page, candidates, blocking_contexts } => DiagnosticInputs {
                observation,
                prerequisite: Some(page),
                participants: candidates,
                context: blocking_contexts,
            },
            Self::PageTaskHolders { observation, page, parent } => DiagnosticInputs {
                observation,
                prerequisite: Some(page),
                participants: std::slice::from_ref(parent.as_ref()),
                context: &[],
            },
            Self::RequestMemory { observation, peers, .. } => DiagnosticInputs::from_observation(observation, peers),
            Self::CompilationAdmission { report } => {
                DiagnosticInputs::from_observation(&report.observation, &report.gateways)
            }
        }
    }

    fn came_in_time(&self) -> bool {
        !matches!(self, Self::PageWait { after_wait: true, .. })
    }

    fn roles_are_valid(&self) -> bool {
        let observation = self.inputs().observation;
        if !matches!(observation.native_key, NativeRecordIdentity::Operational { .. }) {
            return false;
        }
        match self {
            Self::PageWait { blocking_contexts, .. } => {
                blocking_contexts.len() <= crate::page_wait_blocking::MAX_PAGE_WAIT_BLOCKING_CONTEXTS
                    && DiagnosticEvidenceRef::are_distinct(blocking_contexts)
                    && blocking_contexts
                        .iter()
                        .all(|reference| reference.stream == TelemetryStream::ActivityObservations)
            }
            Self::PageWaitWriters { page, candidates, blocking_contexts, .. } => {
                page.stream == TelemetryStream::OperationalSamples
                    && matches!(page.native_key, NativeRecordIdentity::Operational { .. })
                    && page.as_ref() != observation
                    && (1..=MAX_PAGE_WAIT_WRITER_CANDIDATES).contains(&candidates.len())
                    && DiagnosticEvidenceRef::are_distinct(candidates)
                    && blocking_contexts.len() <= crate::page_wait_blocking::MAX_PAGE_WAIT_BLOCKING_CONTEXTS
                    && DiagnosticEvidenceRef::are_distinct(blocking_contexts)
                    && candidates.iter().chain(blocking_contexts).all(|reference| {
                        reference.stream == TelemetryStream::ActivityObservations
                            && reference.capture_ref() == candidates[0].capture_ref()
                    })
            }
            Self::PageTaskHolders { page, parent, .. } => {
                page.stream == TelemetryStream::OperationalSamples
                    && matches!(page.native_key, NativeRecordIdentity::Operational { .. })
                    && parent.stream == TelemetryStream::ActivityObservations
                    && matches!(parent.native_key, NativeRecordIdentity::Activity(_))
                    && page.as_ref() != observation
                    && parent.as_ref() != observation
            }
            Self::CompilationAdmission { report } => report.is_valid(),
            Self::RequestMemory { observation, peers, statements } => {
                peers.len() < MAX_DIAGNOSTIC_INPUTS && GrantReceipts::valid_report(observation, peers, statements)
            }
        }
    }
}

impl<Source> culprit_protocol::own_focus::ExplainsDiagnosis<Source, crate::facts::snapshot::RequestIn<Source::Row>>
    for MssqlDiagnosticReport
where
    Source: crate::facts::snapshot::OwnSource
        + culprit_protocol::activity::ActivityFrameSource<crate::facts::snapshot::RequestIn<Source::Row>>,
    Source::Record: From<crate::facts::snapshot::RequestIn<Source::Row>>,
    crate::facts::snapshot::RequestIn<Source::Row>: Clone + PartialEq + Serialize,
    crate::request_work::page_waits::focus::writers::PageWaitWriterFocus<
        crate::facts::snapshot::RequestIn<Source::Row>,
    >: Serialize,
    crate::request_work::page_waits::focus::holders::PageTaskHolderFocus<
        crate::facts::snapshot::RequestIn<Source::Row>,
    >: Serialize,
{
    fn needs_poll(&self) -> bool {
        matches!(self, Self::PageWait { .. })
    }

    fn explain(
        &self,
        read: &culprit_protocol::own_focus::DiagnosisRead<'_, Source, crate::facts::snapshot::RequestIn<Source::Row>>,
    ) -> culprit_model::Result<culprit_protocol::derived_diagnosis::explanation::IncidentExplanation> {
        use crate::request_work::{compiler::report as compiler, memory, page_waits::report::incident};
        use culprit_model::{
            coverage::read_outcome, engine_access::EngineAccess, error_detail::DeliveryProblem, locate_error,
        };
        use culprit_protocol::own_rows::StoredRow as _;

        let invalid = || locate_error!(DeliveryProblem::Integrity.error());
        let registered = read.roster.require(&read.owner.id())?;
        if !std::ptr::eq(read.owner.spec(), registered.spec()) {
            return Err(invalid());
        }
        let access = EngineAccess::admitted(read.owner);
        access.require_owner(read.source.target_partition().0.engine())?;

        let observations_with_outcome = |source_id: &str| {
            let header = read.source.operational_header().ok_or_else(invalid)?;
            let coverage = header.sources.iter().find(|entry| entry.source == source_id).ok_or_else(invalid)?;
            let matching = read.observations_for(source_id).count();
            let outcome = read_outcome(coverage, matching, read.read_complete)?;
            let observations: Vec<_> = read.rows.iter().map(|(_, row)| *row).collect();
            Ok::<_, culprit_model::Error>((outcome, observations))
        };

        match self {
            Self::RequestMemory { .. } => {
                let header = read.source.operational_header().ok_or_else(invalid)?;
                let [coverage] = header.sources.as_slice() else {
                    return Err(invalid());
                };
                let point = read.selected()?;
                memory::incident::explain_recorded(
                    read.source,
                    point.sample().key,
                    coverage,
                    read.read_complete,
                    &read.rows,
                    access,
                )
            }
            Self::CompilationAdmission { .. } => {
                let point = read.selected()?;
                let (outcome, observations) = observations_with_outcome(point.sample().source.as_str())?;
                let context = read.source.operational_context()?;
                let receipt = &read.rows.get(read.position).ok_or_else(invalid)?.0;
                compiler::explain_recorded_point(
                    point,
                    &context,
                    &observations,
                    &outcome,
                    receipt,
                    culprit_check_kit::presentation::statement::code_note,
                )
            }
            Self::PageWait { .. } => {
                let point = read.selected()?;
                let (outcome, observations) = observations_with_outcome(point.sample().source.as_str())?;
                incident::explain_recorded_waiter(
                    read.source,
                    &observations,
                    &outcome,
                    point.sample().key,
                    read.poll,
                    access,
                )
            }
            Self::PageWaitWriters { .. } => {
                let point = read.selected()?;
                let outcome = read.sole_outcome()?;
                let receipt = &read.rows.get(read.position).ok_or_else(invalid)?.0;
                incident::recorded_writers(read.source, point, &outcome, read.owner, receipt)
            }
            Self::PageTaskHolders { .. } => {
                let point = read.selected()?;
                let outcome = read.sole_outcome()?;
                let receipt = &read.rows.get(read.position).ok_or_else(invalid)?.0;
                incident::recorded_holders(read.source, point, &outcome, receipt)
            }
        }
    }
}
