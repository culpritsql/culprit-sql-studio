//! A retained grant is a later observation of the original request's reservation, with its own wait duration.
use super::operational::distinct_rows;
use crate::request_work::memory::{incident, output_retention, receipts::RecordedGrant};
use crate::request_work::{
    memory::{ExecutionGrantObservation, MAX_REQUEST_MEMORY_OBSERVATIONS, focus::GrantPoint},
    participant::MssqlRequestFocus,
};
use culprit_model::{
    Counter, Result, SourceState, StateSourceCoverage, engine_access::EngineAccess, waits::WaitMechanism,
};
use culprit_mssql_portable::reports::memory::OutputGrantRetentionReport;
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;
use culprit_protocol::source_read::SnapshotReceipts;
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, TelemetryStream,
    activity::{ActivityLock, ActivityRequestFocus, ActivityWait, RequestPoint, RequestSession},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct OutputGrantRetentionAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    /// Exact matched native reservation, not a claim that an output wait was still present or caused a peer's wait.
    #[serde(deserialize_with = "Option::deserialize")]
    pub subject: Option<DiagnosticEvidenceRef>,
    pub peers: Vec<DiagnosticEvidenceRef>,
    /// Native current-wait duration at the original and later point. No start time or continuity is inferred.
    #[serde(deserialize_with = "Option::deserialize")]
    pub original_wait_ms: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub observed_output_wait_ms: Option<Counter>,
}
type Reservation<N, L> = ExecutionGrantObservation<RequestPoint<N, L>>;
type Grant<'a, N, L> = RecordedGrant<'a, RequestPoint<N, L>>;

fn response_point<'a, N: RequestSession, L: ActivityLock>(
    request: &'a ActivityRequestFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
) -> Result<GrantPoint<'a>> {
    GrantPoint::new(request.request_origin(), &context.observed_from, &context.observed_until, None)
        .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}

impl OutputGrantRetentionAnswer {
    /// The host authenticates the result envelope and supplies every original row.
    /// GrantPoint assigns roles using the native request generation and point clock.
    pub fn from_grants<N: RequestSession, L: ActivityLock>(
        read: SnapshotReceipts,
        request: &ActivityRequestFocus<RequestPoint<N, L>>,
        grants: &[Grant<'_, N, L>],
    ) -> Result<Self> {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        let SnapshotReceipts { basis, basis_context, result, result_context, source_state } = read;
        if !request.matches_original_capture(&basis, &basis_context) {
            return Err(invalid());
        }
        let subject = response_point(request, &result_context)?.checked_subject_index(grants, true)?;
        let mut peers = Vec::with_capacity(grants.len().saturating_sub(1));
        for (index, (receipt, _)) in grants.iter().enumerate() {
            if receipt.row_ordinal as usize != index {
                return Err(invalid());
            }
            if Some(index) != subject {
                peers.push((*receipt).clone());
            }
        }
        let subject_wait = subject.and_then(|index| grants[index].1.request.as_ref()).and_then(|row| row.wait.as_ref());
        let answer = Self {
            basis,
            basis_context,
            result,
            result_context,
            source_state,
            subject: subject.map(|index| grants[index].0.clone()),
            peers,
            original_wait_ms: request.original.wait.as_ref().and_then(|wait| wait.elapsed_ms),
            observed_output_wait_ms: output_wait_ms(subject_wait),
        };
        answer.is_valid().then_some(answer).ok_or_else(invalid)
    }

    /// The focus retains the original request generation. Each reopened response row
    /// must still have its declared role, even if the triggering activity is unavailable.
    pub fn verify_selection<'a, N: RequestSession, L: ActivityLock>(
        &self,
        request: &ActivityRequestFocus<RequestPoint<N, L>>,
        declared: u32,
        complete: bool,
        grants: &[Grant<'a, N, L>],
    ) -> Result<Option<&'a Reservation<N, L>>> {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        let count = self.peers.len() + usize::from(self.subject.is_some());
        if !self.is_valid()
            || !self.matches_request(request)
            || count != declared as usize
            || grants.len() > count
            || complete && grants.len() != count
            || !grants.windows(2).all(|pair| pair[0].0.row_ordinal < pair[1].0.row_ordinal)
        {
            return Err(invalid());
        }
        let subject = response_point(request, &self.result_context)?.checked_subject_index(grants, complete)?;
        for (index, &(receipt, grant)) in grants.iter().enumerate() {
            if Some(index) == subject {
                if self.subject.as_ref() != Some(receipt)
                    || !self.matches_subject_wait(grant.request.as_ref().and_then(|row| row.wait.as_ref()))
                {
                    return Err(invalid());
                }
            } else {
                let position = self
                    .peers
                    .binary_search_by_key(&receipt.row_ordinal, |peer| peer.row_ordinal)
                    .map_err(|_| invalid())?;
                if &self.peers[position] != receipt {
                    return Err(invalid());
                }
            }
        }
        Ok(subject.map(|index| grants[index].1))
    }

    /// The report can describe the request's wait only for a reservation proved by
    /// the authenticated roster. Peers still contribute their own memory context.
    pub fn explain<N: RequestSession, L: ActivityLock>(
        &self,
        request: &ActivityRequestFocus<RequestPoint<N, L>>,
        coverage: &StateSourceCoverage,
        complete: bool,
        grants: &[Grant<'_, N, L>],
        engine: EngineAccess,
    ) -> Result<OutputGrantRetentionReport> {
        if coverage.state != self.source_state {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let subject = self.verify_selection(request, coverage.records, complete, grants)?;
        let memory = incident::report(&self.result_context, coverage, complete, grants, engine)?;
        Ok(output_retention::render(
            memory,
            subject.map(ExecutionGrantObservation::key).transpose()?,
            complete,
            self.original_wait_ms,
            self.observed_output_wait_ms,
        ))
    }

    pub fn retained_explanation<N: RequestSession, L: ActivityLock>(
        &self,
        request: &ActivityRequestFocus<RequestPoint<N, L>>,
        coverage: &StateSourceCoverage,
        complete: bool,
        grants: &[Grant<'_, N, L>],
        engine: EngineAccess,
    ) -> Result<IncidentExplanation> {
        let report = self.explain(request, coverage, complete, grants, engine)?;
        incident::output_wait(report, grants)
    }

    pub fn explain_reopened<'a, Source: crate::facts::snapshot::OwnSource>(
        &self,
        proof: &super::prerequisite::MssqlPrerequisite<crate::facts::snapshot::RequestIn<Source::Row>>,
        source: &Source,
        coverage: &StateSourceCoverage,
        complete: bool,
        entries: &'a [(DiagnosticEvidenceRef, &'a Source::Row)],
        roster: &culprit_model::Roster,
    ) -> Result<IncidentExplanation> {
        let request = proof.output_wait_request().ok_or_else(|| {
            culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error())
        })?;
        let grants = crate::request_work::memory::receipts::recorded_grants(entries)?;
        let engine = EngineAccess::admitted(roster.require(&source.target_partition().0.engine())?);
        self.retained_explanation(request, coverage, complete, &grants, engine)
    }

    pub fn matches_request<N: RequestSession, L: ActivityLock>(
        &self,
        request: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> bool {
        request.output_memory_wait().is_some()
            && request.matches_original_capture(&self.basis, &self.basis_context)
            && request.original.wait.as_ref().and_then(|wait| wait.elapsed_ms) == self.original_wait_ms
    }

    pub fn is_valid(&self) -> bool {
        let records = self.peers.len() + usize::from(self.subject.is_some());
        self.result.follows_local_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && self.basis.stream == TelemetryStream::ActivityObservations
            && self.peers.len() < MAX_REQUEST_MEMORY_OBSERVATIONS
            && (self.subject.is_some() || self.peers.is_empty() && self.observed_output_wait_ms.is_none())
            && distinct_rows(
                &self.result,
                crate::sources::CURRENT_REQUEST_MEMORY.name,
                records,
                [self.subject.as_slice(), self.peers.as_slice()],
            ) == Some(records)
            && match self.source_state {
                SourceState::Collected => self.subject.is_some(),
                SourceState::Partial => true,
                SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => self.subject.is_none(),
            }
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.subject.iter()).chain(&self.peers)
    }

    fn matches_subject_wait<Native>(&self, wait: Option<&ActivityWait<Native>>) -> bool {
        self.observed_output_wait_ms == output_wait_ms(wait)
    }
}

fn output_wait_ms<Native>(wait: Option<&ActivityWait<Native>>) -> Option<Counter> {
    wait.filter(|wait| {
        wait.native_type.as_deref().and_then(crate::activity::waits::mechanism)
            == Some(WaitMechanism::ClientResultOutput)
    })?
    .elapsed_ms
}

/// Bind the original request and authenticated reservation receipts to their native report.
pub fn explain_captured<D, Settings, RequestHeader, Blocking, Scope, Fact, Focus, Source, Row>(
    focus: &Focus,
    answer: &OutputGrantRetentionAnswer,
    read: &culprit_protocol::captured_snapshot::CapturedSnapshotRead<Source, Row>,
    engine: EngineAccess,
) -> Result<OutputGrantRetentionReport>
where
    D: culprit_protocol::NativeDatasetRules + From<crate::dataset::MssqlDataset>,
    Fact: culprit_protocol::source_observation::ReadScope,
    Fact::Question: culprit_protocol::source_read::ReadQuestion<Dataset = culprit_protocol::DatasetFields<D>>,
    Focus: culprit_protocol::source_read::SelectedRead<Dataset = D, Question = Fact::Question, Scope = Fact>
        + culprit_protocol::source_read::AsksAboutRequest<crate::facts::snapshot::RequestIn<Row>>,
    Source: culprit_protocol::captured_snapshot::OperationalSource<Row>
        + culprit_protocol::source_observation::CollectionSource<
            Observation = culprit_protocol::source_observation::SourceObservation<
                culprit_protocol::DatasetFields<D>,
                Settings,
                RequestHeader,
                Blocking,
                Scope,
                Fact,
            >,
        >,
    Source::Record: From<Row>,
    Row: crate::facts::snapshot::OwnRow,
{
    use crate::facts::{MssqlFact, snapshot::SnapshotSample as _};
    use culprit_protocol::{DatasetFields, source_observation::SourceObservation, source_read::ReadQuestion as _};

    let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
    let request = focus
        .asked_request()
        .filter(|_| {
            focus
                .question()
                .accepts_dataset(DatasetFields::Native(crate::dataset::MssqlDataset::CurrentRequestMemory.into()))
        })
        .filter(|request| request.output_memory_wait().is_some())
        .ok_or_else(invalid)?;
    if read.origin.capture != answer.result
        || SourceObservation::response_scope(&read.description, focus, &answer.result_context, answer.source_state)?
            .is_none()
    {
        return Err(invalid());
    }
    let coverage = read.source_coverage(read.description.source_name()).ok_or_else(invalid)?;
    let references = read.captured_references()?;
    let grants = references
        .iter()
        .zip(&read.observations)
        .map(|(receipt, row)| match row.native_fact() {
            Some(MssqlFact::ExecutionGrant(grant)) => Ok((receipt, grant.as_ref())),
            _ => Err(invalid()),
        })
        .collect::<Result<Vec<_>>>()?;
    answer.explain(request, coverage, read.read_complete, &grants, engine)
}

pub mod retention {
    pub use super::explain_captured as explain;
}

#[cfg(test)]
mod tests;
