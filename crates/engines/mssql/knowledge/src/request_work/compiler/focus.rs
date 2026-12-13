//! Compiler admission follow-ups name one affected native request, never a pool member or memory owner.
use super::{CompilerGatewayFacts, CompilerParticipants};
use crate::operations::compiler_receipts::{CompilationAdmissionReport, CompilerInput, CompilerPoint};
use crate::request_work::participant::MssqlRequestFocus;
use crate::{
    facts::snapshot::SnapshotSample, read_sources::query_store::COMPILATION_GATEWAYS,
    request_work::participant::RequestObservation,
};
use culprit_model::{NativeIdentity, Result};
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};
use culprit_protocol::StateSnapshotDescription;
use culprit_protocol::activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession};
use culprit_protocol::{CollectionStop, DiagnosticEvidenceRef, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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
    /// Exact independently read gateway roster. Membership of the affected request in these pools is unknown.
    pub gateways: Vec<NativeIdentity>,
}

impl<N: RequestSession, L: ActivityLock> ActivityCompilationAdmissionFocusResult<RequestPoint<N, L>> {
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
            &self.gateways,
        )
    }

    pub fn is_valid(&self) -> bool {
        self.point().is_some()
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
        let request = &self.focus;
        request.source == source
            && request.partition == context.partition
            && request.database_writable == context.database_writable
            && request.original.key == actor.key
            && actor.statement_identity.as_ref() == Some(&request.statement_identity)
            && context.has_qualified_local_owner()
            && request.target.same_resource(&context.target)
            && request.is_compilation_admission_focus()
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
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a Row)>,
    ) -> Result<Option<CompilationAdmissionReport>>
    where
        RequestPoint<N, L>: 'a,
    {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        self.point().ok_or_else(invalid)?.report(rows.into_iter().map(|(receipt, row)| {
            let input = row.compiler_input().ok_or_else(invalid)?;
            Ok((receipt, input))
        }))
    }

    pub fn matches_report<'a, Row: CompilerEvidence<Request = RequestPoint<N, L>> + 'a>(
        &self,
        expected: &CompilationAdmissionReport,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a Row)>,
    ) -> bool
    where
        RequestPoint<N, L>: 'a,
    {
        self.report(rows).is_ok_and(|report| report.is_some_and(|report| report.same_inputs(expected)))
    }

    pub(crate) fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && crate::request_work::compiler::validates_focused_admission_header(
                snapshot.records,
                self.gateways.len(),
                self.membership == CompilationAdmissionMembership::Observed,
                &snapshot.observed_from,
                &snapshot.observed_until,
                &self.observed_from,
                &self.observed_until,
            )
    }
}
