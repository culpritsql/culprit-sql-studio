//! A grant or compiler population explains its affected request. Neither missing
//! grants nor an idle gateway can establish that the earlier request disappeared.
use super::MssqlDiagnosticReport;
use crate::{
    operations::compiler_receipts::CompilationAdmissionReport,
    request_work::{
        compiler::focus::ActivityCompilationAdmissionFocusResult,
        memory::{focused::ActivityRequestMemoryFocusResult, receipts::GrantReceipts},
    },
};
use culprit_model::Result;
use culprit_mssql_portable::reports::focus::{
    CompilationAdmissionMembership, FocusSourceState, RequestMemoryMembership,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, StateSnapshotDescription,
    activity::{ActivityLock, RequestPoint, RequestSession},
    collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::{FocusResult, NewAnswer, RevisionEvidence},
};

/// `too_late` if the server showed that the request waits no more. As long as others wait for the same, a later poll then
/// asks once more.
fn unavailable(source: FocusSourceState, too_late: bool) -> FocusResult<MssqlDiagnosticReport> {
    let issue = match source {
        FocusSourceState::Changed => DiagnosticAnalysisIssue::SourceChanged,
        FocusSourceState::Matched if too_late => DiagnosticAnalysisIssue::NativeContextGone,
        FocusSourceState::Matched | FocusSourceState::Unverified => DiagnosticAnalysisIssue::EvidenceUnavailable,
    };
    FocusResult::unresolved(None, issue)
}

impl<N: RequestSession, L: ActivityLock> ActivityCompilationAdmissionFocusResult<RequestPoint<N, L>> {
    /// What this capture says about the gateways, and what everybody ran who waited to compile.
    pub fn compiler_analysis<D>(
        &self,
        snapshot: &StateSnapshotDescription<D>,
        capture: &DiagnosticCaptureRef,
        report: Option<&CompilationAdmissionReport>,
    ) -> FocusResult<MssqlDiagnosticReport> {
        let found = self.gateway_analysis(snapshot, report);
        self.read(capture).iter().fold(found, |found, read| found.with_answer(NewAnswer::of(read)))
    }

    fn gateway_analysis<D>(
        &self,
        snapshot: &StateSnapshotDescription<D>,
        report: Option<&CompilationAdmissionReport>,
    ) -> FocusResult<MssqlDiagnosticReport> {
        let Some(report) = report else {
            return unavailable(self.source, self.membership == CompilationAdmissionMembership::NotObserved);
        };
        let report = MssqlDiagnosticReport::CompilationAdmission { report: Box::new(report.clone()) };
        if snapshot.sources.iter().all(|source| source.complete_scope) {
            FocusResult::analyzed(report)
        } else {
            FocusResult::partial(Some(report), DiagnosticAnalysisIssue::EvidenceUnavailable)
        }
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityRequestMemoryFocusResult<RequestPoint<N, L>> {
    /// What this capture says about the memory, and what everybody ran who had or awaited it.
    pub fn memory_analysis(
        &self,
        capture: &DiagnosticCaptureRef,
        receipts: Option<&GrantReceipts<'_>>,
        latest: &DiagnosticEvidenceRef,
    ) -> Result<FocusResult<MssqlDiagnosticReport>> {
        let found = self.grant_analysis(receipts, latest)?;
        Ok(self.read(capture).iter().fold(found, |found, read| found.with_answer(NewAnswer::of(read))))
    }

    fn grant_analysis(
        &self,
        receipts: Option<&GrantReceipts<'_>>,
        latest: &DiagnosticEvidenceRef,
    ) -> Result<FocusResult<MssqlDiagnosticReport>> {
        let Some(receipts) = receipts else {
            return Ok(unavailable(self.source, self.membership == RequestMemoryMembership::NotObserved));
        };
        if !RevisionEvidence::within_input_budget(receipts.references().chain([&self.focus.parent, latest]))? {
            return Ok(FocusResult::unresolved(None, DiagnosticAnalysisIssue::BudgetExhausted));
        }
        Ok(FocusResult::analyzed(MssqlDiagnosticReport::RequestMemory {
            observation: receipts.subject().clone(),
            peers: receipts.peers().cloned().collect(),
        }))
    }
}

#[cfg(test)]
mod tests;
