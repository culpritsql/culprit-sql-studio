//! Operational follow-ups share one population check before interpreting their own receipts.
use super::invalid;
use crate::{
    dataset::MssqlDataset,
    facts::snapshot::{OwnSource, RequestIn, SnapshotSample as _},
    read_sources::query_store::QUERY_COMPILATION,
    request_work::task_space::report::{self as task_space, TaskSpaceReport},
    source_read::{
        output_grant::OutputGrantRetentionAnswer,
        prerequisite::MssqlPrerequisite,
        query_compilation::{QueryCompilationAnswer, QueryCompilationSelection},
    },
};
use culprit_model::{
    EngineAccess, Result, Roster, StateSourceCoverage, coverage::read_outcome, error_detail::DeliveryProblem,
    locate_error,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields, DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation,
    own_rows::StoredRow as _,
};

pub(super) struct AnswerRows<'r, Source: OwnSource> {
    source: &'r Source,
    entries: Vec<(DiagnosticEvidenceRef, &'r Source::Row)>,
    complete: bool,
}

impl<'r, Source: OwnSource> AnswerRows<'r, Source> {
    pub fn checked(
        source: &'r Source,
        entries: Vec<(DiagnosticEvidenceRef, &'r Source::Row)>,
        complete: bool,
    ) -> Result<Self> {
        source.validate_population(entries.iter().map(|(_, row)| *row), complete)?;
        Ok(Self { source, entries, complete })
    }

    fn sole_coverage(&self) -> Result<&StateSourceCoverage> {
        let header = self.source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
        if !header.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let [coverage] = header.sources.as_slice() else {
            return Err(locate_error!(invalid()));
        };
        Ok(coverage)
    }

    pub fn output_grant(
        &self,
        proof: &MssqlPrerequisite<RequestIn<Source::Row>>,
        answer: &OutputGrantRetentionAnswer,
        roster: &Roster,
    ) -> Result<IncidentExplanation> {
        answer.explain_reopened(proof, self.source, self.sole_coverage()?, self.complete, &self.entries, roster)
    }

    pub fn task_space(&self, roster: &Roster) -> Result<TaskSpaceReport> {
        let (target, _) = self.source.target_partition();
        if !matches!(target, CollectionTarget::Database(db) if db.engine == crate::ID) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        let owner = roster.require(&target.engine())?;
        EngineAccess::admitted(owner).require_owner(&crate::ID)?;
        let header = self.source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
        if header.dataset != DatasetFields::Native(MssqlDataset::TaskSpace.into()) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        let coverage = self.sole_coverage()?;
        let tasks = self
            .entries
            .iter()
            .map(|(_, row)| {
                row.native_fact().and_then(|fact| fact.task_space()).ok_or_else(|| locate_error!(invalid()))
            })
            .collect::<Result<Vec<_>>>()?;
        let outcome = read_outcome(coverage, tasks.len(), self.complete)?;
        task_space::explain_capture(&tasks, &outcome, &self.source.operational_context()?)
    }

    pub fn compilation<Record>(
        &self,
        answer: &QueryCompilationAnswer,
        roster: &Roster,
        record: impl FnOnce(&DiagnosticEvidenceRef) -> Result<Option<Record>>,
    ) -> Result<IncidentExplanation> {
        let name = QUERY_COMPILATION.id;
        let header = self.source.operational_header().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        let coverage =
            header.sources.iter().find(|entry| entry.source == name).ok_or_else(|| locate_error!(invalid()))?;
        let matching = self.entries.iter().filter(|(_, row)| row.sample().source.as_str() == name).count();
        let outcome = read_outcome(coverage, matching, self.complete)?;
        let context = self.source.operational_context()?;
        let engine = EngineAccess::admitted(roster.require(&context.target.engine())?);
        let selected_present = match &answer.selection {
            QueryCompilationSelection::Observed { observation, .. } => record(observation)?.is_some(),
            _ => true,
        };
        let observations = self.entries.iter().map(|(_, row)| *row).collect::<Vec<_>>();
        answer.explain_reopened(&context, &observations, &outcome, selected_present, engine)
    }
}
