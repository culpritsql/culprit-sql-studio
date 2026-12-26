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
use culprit_mssql_portable::reports::focus::{
    CompilationAdmissionMembership, FocusSourceState, RequestMemoryMembership,
};
use culprit_protocol::{
    StateSnapshotDescription,
    activity::{ActivityLock, RequestPoint, RequestSession},
    collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::FocusResult,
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
    /// What this capture says about the gateways.
    pub fn compiler_analysis<D>(
        &self,
        snapshot: &StateSnapshotDescription<D>,
        report: Option<CompilationAdmissionReport>,
    ) -> FocusResult<MssqlDiagnosticReport> {
        let Some(report) = report else {
            return unavailable(self.source, self.membership == CompilationAdmissionMembership::NotObserved);
        };
        let report = MssqlDiagnosticReport::CompilationAdmission { report: Box::new(report) };
        if snapshot.sources.iter().all(|source| source.complete_scope) {
            FocusResult::analyzed(report)
        } else {
            FocusResult::partial(Some(report), DiagnosticAnalysisIssue::EvidenceUnavailable)
        }
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityRequestMemoryFocusResult<RequestPoint<N, L>> {
    /// What this capture says about the memory.
    pub fn memory_analysis(&self, receipts: Option<&GrantReceipts<'_>>) -> FocusResult<MssqlDiagnosticReport> {
        let Some(receipts) = receipts else {
            return unavailable(self.source, self.membership == RequestMemoryMembership::NotObserved);
        };
        FocusResult::analyzed(MssqlDiagnosticReport::RequestMemory {
            observation: receipts.subject().clone(),
            peers: receipts.peers().cloned().collect(),
            statements: receipts.statements().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests;
