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
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::{
    DiagnosticEvidenceRef, StateSnapshotDescription,
    collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::{FocusResult, RevisionEvidence},
};

fn unavailable(source: FocusSourceState) -> FocusResult<MssqlDiagnosticReport> {
    let issue = if source == FocusSourceState::Changed {
        DiagnosticAnalysisIssue::SourceChanged
    } else {
        DiagnosticAnalysisIssue::EvidenceUnavailable
    };
    FocusResult::unresolved(None, issue)
}

impl<Row> ActivityCompilationAdmissionFocusResult<Row> {
    pub fn compiler_analysis<D>(
        &self,
        snapshot: &StateSnapshotDescription<D>,
        report: Option<&CompilationAdmissionReport>,
    ) -> FocusResult<MssqlDiagnosticReport> {
        let Some(report) = report else {
            return unavailable(self.source);
        };
        let report = MssqlDiagnosticReport::CompilationAdmission { report: Box::new(report.clone()) };
        if snapshot.sources.iter().all(|source| source.complete_scope) {
            FocusResult::analyzed(report)
        } else {
            FocusResult::partial(Some(report), DiagnosticAnalysisIssue::EvidenceUnavailable)
        }
    }
}

impl<Row> ActivityRequestMemoryFocusResult<Row> {
    pub fn grant_analysis(
        &self,
        receipts: Option<&GrantReceipts<'_>>,
        latest: &DiagnosticEvidenceRef,
    ) -> Result<FocusResult<MssqlDiagnosticReport>> {
        let Some(receipts) = receipts else {
            return Ok(unavailable(self.source));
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
