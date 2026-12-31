//! Compiler admission follow-ups name one affected native request, never a pool member or memory owner.
use super::{CompilerGatewayFacts, CompilerLookup, CompilerParticipants, CompilerRead};
use crate::request_work::{
    asked_texts::{self, AskedTexts},
    participant::{MssqlRequestFocus, RequestObservation, is_about_original},
};
use crate::{
    facts::{
        MssqlFact,
        snapshot::{FactRow, RequestIn, SnapshotSample},
    },
    operations::compiler_receipts::{CompilationAdmissionReport, CompilerInput, CompilerPoint},
    read_sources::query_store::COMPILATION_GATEWAYS,
};
use culprit_model::{
    Result, SourceFailure,
    coverage::{SourcePart, StateSourceCoverage, WhyPartial},
    identity::FocusedRequestMembership,
};
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};
use culprit_protocol::{
    CollectionStop, CollectionSubject, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
};
use culprit_protocol::{
    StateSnapshotDescription,
    activity::{
        ACTIVITY_SESSIONS_SOURCE, ActivityLock, ActivityRequestFocus, AskedChain, ChainAnswers, ChainRead,
        RequestPoint, RequestSession,
    },
    own_rows::SharedBody,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

impl CompilerLookup {
    pub fn for_request<N: RequestSession, L: ActivityLock>(
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
        waiters: Option<&AskedChain>,
        subject: &CollectionSubject,
        partition: Option<&SourcePartition>,
    ) -> Result<Self> {
        let invalid = || CollectionStop::InvalidPage.error();
        if focus.source != ACTIVITY_SESSIONS_SOURCE || !focus.is_compilation_admission_focus() {
            return Err(invalid());
        }
        let shared = match subject {
            CollectionSubject::Database => None,
            CollectionSubject::ConfiguredConnection { .. } => return Err(invalid()),
            // The poll of a whole server already says in which run it saw the request.
            CollectionSubject::Shared { resource } => {
                let own = focus.was_seen_in(subject).then_some(&focus.partition);
                Some((resource.clone(), partition.or(own).ok_or_else(invalid)?.clone()))
            }
        };
        Ok(Self {
            origin: focus.request_origin().into_owned(),
            epoch: focus.epoch.clone(),
            query_hash: focus.original.query_hash.clone(),
            shared,
            ran: waiters.map(|others| asked_texts::recorded(focus, others)),
        })
    }
}

impl CompilerRead {
    /// Takes the texts out of the read, because only the result needs them.
    pub fn focus_result<N: RequestSession, L: ActivityLock>(
        &mut self,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
        waiters: Option<&AskedChain>,
    ) -> ActivityCompilationAdmissionFocusResult<RequestPoint<N, L>>
    where
        RequestPoint<N, L>: Clone,
    {
        let membership = match self.membership {
            FocusedRequestMembership::Observed => CompilationAdmissionMembership::Observed,
            FocusedRequestMembership::NotObserved => CompilationAdmissionMembership::NotObserved,
            FocusedRequestMembership::Unavailable => CompilationAdmissionMembership::Unverified,
        };
        ActivityCompilationAdmissionFocusResult {
            focus: focus.clone(),
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            source: FocusSourceState::Matched,
            membership,
            gateways: self.gateways.len() as u32,
            waiters: AskedTexts::said(self.texts.take(), focus, waiters),
        }
    }

    /// The request and gateway rows share one receipt. A failed gateway read cannot establish absence.
    pub fn coverage(&self) -> Result<StateSourceCoverage> {
        let count = u32::try_from(self.gateways.len() + usize::from(self.waiter.is_some()))
            .map_err(|_| CollectionStop::InvalidPage.error())?;
        let is_gone = self.membership != FocusedRequestMembership::Observed;
        let mut coverage = StateSourceCoverage::collected(COMPILATION_GATEWAYS.id.into(), count)
            .with_part(is_gone.then_some(SourcePart::Because(WhyPartial::RequestsGone)));
        if let Some(error) = &self.gateway_failure {
            coverage = coverage.with_failure(Some(SourceFailure::of(error, crate::rights::STATE.named)));
            coverage.stopped = Some(CollectionStop::from_error(error));
        }
        Ok(coverage)
    }
}

impl<Row: FactRow> CompilerEvidence for Row {
    type Request = RequestIn<Row::Kept>;

    fn compiler_sample(&self) -> Option<CompilerInput<'_, Self::Request>> {
        if let Some(SharedBody::Counters(counters)) = self.shared_body() {
            return Some(CompilerInput::Gateway(counters));
        }
        let MssqlFact::CompilerWaiter(point) = self.native_fact()? else { return None };
        Some(CompilerInput::Waiter(point))
    }
}

/// The host lends the original payload. SQL Server owns the gateway source, counters and exact row key.
pub trait CompilerEvidence: SnapshotSample {
    type Request: RequestObservation;
    fn compiler_sample(&self) -> Option<CompilerInput<'_, Self::Request>>;

    fn compiler_input(&self) -> Option<CompilerInput<'_, Self::Request>> {
        if self.sample_identity().source.as_str() != COMPILATION_GATEWAYS.id || !self.is_valid() {
            return None;
        }
        self.compiler_sample()
    }

    fn compiler_gateway_facts(&self) -> Result<CompilerGatewayFacts<'_>> {
        let Some(CompilerInput::Gateway(counters)) = self.compiler_sample() else {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        };
        let observed = self.sample_identity();
        if observed.source.as_str() != COMPILATION_GATEWAYS.id || counters.key()? != observed.key {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        CompilerGatewayFacts::from_counters(counters)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ActivityCompilationAdmissionFocusResult<Row> {
    pub focus: ActivityRequestFocus<Row>,
    pub observed_from: String,
    pub observed_until: String,
    pub source: FocusSourceState,
    pub membership: CompilationAdmissionMembership,
    /// How many gateways the server has. The rows name them, because many resource pools have no room in the file that
    /// describes the capture. Which pool the request belongs to is unknown.
    pub gateways: u32,
    /// What the server said about those who waited in the poll, also if nobody waits any more. `None` if nobody asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waiters: Option<ChainAnswers>,
}

impl<N: RequestSession, L: ActivityLock> ActivityCompilationAdmissionFocusResult<RequestPoint<N, L>> {
    /// Whether it says something about exactly those whom the question named.
    pub fn answers(&self, waiters: Option<&AskedChain>) -> bool {
        asked_texts::is_answer_about(&self.focus, waiters, self.waiters.as_ref())
    }

    /// What it brought back of the statements, as a follow-up about a lock does.
    pub fn read<'f>(&'f self, capture: &'f DiagnosticCaptureRef) -> Option<ChainRead<'f, RequestPoint<N, L>>> {
        asked_texts::read(self.waiters.as_ref(), &self.focus, &self.observed_until, capture)
    }

    fn point(&self) -> Option<CompilerPoint<'_>> {
        let matched = self.source == FocusSourceState::Matched;
        if !self.focus.is_compilation_admission_focus()
            || !matched && self.membership != CompilationAdmissionMembership::Unverified
        {
            return None;
        }
        CompilerPoint::new(
            matched.then(|| self.focus.request_origin()),
            &self.observed_from,
            &self.observed_until,
            self.membership == CompilationAdmissionMembership::Observed,
            self.gateways,
        )
    }

    pub fn is_valid(&self) -> bool {
        self.point().is_some() && self.waiters.as_ref().is_none_or(ChainAnswers::is_valid)
    }

    pub(crate) fn accepts_waiter(&self, waiter: &super::CompilerWaiterObservation<RequestPoint<N, L>>) -> bool {
        self.point().is_some_and(|point| point.accepts(&CompilerInput::Waiter(waiter)))
    }

    pub fn accepts_observation(&self, row: &impl CompilerEvidence<Request = RequestPoint<N, L>>) -> bool {
        self.point().zip(row.compiler_input()).is_some_and(|(point, input)| point.accepts(&input))
    }

    /// A later admission snapshot can corroborate an earlier wait only for the same
    /// request, statement, native process and database role. Capture times may differ.
    pub fn matches_original_request(
        &self,
        source: &str,
        context: &NativeReadContext,
        actor: &RequestPoint<N, L>,
    ) -> bool {
        is_about_original(&self.focus, source, context, actor) && self.focus.is_compilation_admission_focus()
    }

    pub fn matches_participants(&self, participants: &CompilerParticipants) -> bool {
        self.point().is_some_and(|point| point.complete(participants))
    }

    pub fn matches_observations<'a, Row: CompilerEvidence<Request = RequestPoint<N, L>> + 'a>(
        &self,
        rows: impl IntoIterator<Item = &'a Row>,
    ) -> bool
    where
        RequestPoint<N, L>: 'a,
    {
        let Some(point) = self.point() else { return false };
        let mut participants = CompilerParticipants::default();
        for row in rows {
            let Some(input) = row.compiler_input() else { return false };
            if !point.accepts(&input) {
                return false;
            }
            input.record(&mut participants);
        }
        point.complete(&participants)
    }

    pub fn report<'a, Row: CompilerEvidence<Request = RequestPoint<N, L>> + 'a>(
        &self,
        rows: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a Row)>>,
    ) -> Result<Option<CompilationAdmissionReport>>
    where
        RequestPoint<N, L>: 'a,
    {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        self.point().ok_or_else(invalid)?.report(rows.into_iter().map(|row| {
            let (receipt, row) = row?;
            let input = row.compiler_input().ok_or_else(invalid)?;
            Ok((receipt, input))
        }))
    }

    pub(crate) fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && matches!(snapshot.sources.as_slice(), [coverage] if coverage.source == COMPILATION_GATEWAYS.id)
            && crate::request_work::compiler::validates_focused_admission_header(
                snapshot.records,
                self.gateways as usize,
                self.membership == CompilationAdmissionMembership::Observed,
                &snapshot.observed_from,
                &snapshot.observed_until,
                &self.observed_from,
                &self.observed_until,
            )
    }
}

#[cfg(test)]
mod tests;
