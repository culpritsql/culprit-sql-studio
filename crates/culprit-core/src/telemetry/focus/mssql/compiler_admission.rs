//! Compiler admission follow-ups name one affected native request, never a pool member or memory owner.
use crate::telemetry::{ActivityRequestFocus, FocusSourceState};
use culprit_model::Result;
use culprit_model::{ActivityScopeBasis, NativeIdentity};
use culprit_mssql::operations::compiler_receipts::{CompilationAdmissionReport, CompilerPoint};
use culprit_mssql::request_work::compiler::CompilerParticipants;
use culprit_protocol::{ActivityWaitClass, CollectionStop, DiagnosticEvidenceRef};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum CompilationAdmissionMembership {
    Observed,
    /// The original statement is not currently verified as waiting. This does not clear the original episode.
    NotObserved,
    Unverified,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct ActivityCompilationAdmissionFocusResult {
    pub focus: ActivityRequestFocus,
    pub observed_from: String,
    pub observed_until: String,
    pub source: FocusSourceState,
    pub membership: CompilationAdmissionMembership,
    /// Exact independently read gateway roster. Membership of the affected request in these pools is unknown.
    pub gateways: Vec<NativeIdentity>,
}

impl ActivityRequestFocus {
    pub fn is_compilation_admission_focus(&self) -> bool {
        self.is_valid()
            && self.original.scope == ActivityScopeBasis::RequestDatabase
            && self.partition.native_epoch().is_some()
            && self
                .original
                .wait
                .as_ref()
                .is_some_and(|wait| wait.class == Some(ActivityWaitClass::CompilationAdmission))
    }
}

impl ActivityCompilationAdmissionFocusResult {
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

    pub fn accepts_observation(&self, row: &crate::Observation) -> bool {
        self.point().zip(row.compiler_input()).is_some_and(|(point, input)| row.is_valid() && point.accepts(&input))
    }

    pub(in crate::telemetry) fn matches_participants(&self, participants: &CompilerParticipants) -> bool {
        self.point().is_some_and(|point| point.complete(participants))
    }

    pub fn matches_observations<'a>(&self, rows: impl IntoIterator<Item = &'a crate::Observation>) -> bool {
        let Some(point) = self.point() else { return false };
        let mut participants = CompilerParticipants::default();
        for row in rows {
            let Some(input) = row.compiler_input() else { return false };
            if !row.is_valid() || !point.accepts(&input) {
                return false;
            }
            input.record(&mut participants);
        }
        point.complete(&participants)
    }

    pub(in crate::telemetry) fn report<'a>(
        &self,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> Result<Option<CompilationAdmissionReport>> {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        self.point().ok_or_else(invalid)?.report(rows.into_iter().map(|(receipt, row)| {
            let input = row.compiler_input().filter(|_| row.is_valid()).ok_or_else(invalid)?;
            Ok((receipt, input))
        }))
    }

    pub(in crate::telemetry) fn matches_report<'a>(
        &self,
        expected: &CompilationAdmissionReport,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        self.report(rows).is_ok_and(|report| report.is_some_and(|report| report.same_inputs(expected)))
    }
}
