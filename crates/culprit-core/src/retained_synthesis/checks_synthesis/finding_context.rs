//! Bind the selected concrete pipeline and its receipts to the portable replay budgets.
use super::{DerivedFinding, Finding, OutputBudget, ReportPartsBuilder, Result, RetainedAccess};
use crate::Report;
use crate::collected_analysis::CollectedQueryAnalysisResult;
use culprit_model::derived_diagnosis::DerivedGuidance;
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation};
use culprit_protocol::{AssessedChecks, EvaluationSink};
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector,
    derived_diagnosis::{DerivedDiagnosisDescription, DerivedFindingScope, DerivedQuery},
};

pub(super) struct FindingContext<'a> {
    pub description: &'a DerivedDiagnosisDescription,
    pub pipeline: &'a dyn ReportPartsBuilder,
    pub engine: RetainedAccess<'a>,
    pub budget: &'a mut OutputBudget,
    pub evaluations: &'a mut dyn EvaluationSink,
}

impl FindingContext<'_> {
    pub fn assess_query_history(
        &mut self,
        analysis: &CollectedQueryAnalysisResult,
        catalog_inputs: &[u16],
    ) -> Result<()> {
        self.evaluations.record(AssessedChecks {
            owner: self.engine.owner(),
            input: 0,
            scope: DerivedFindingScope::QueryHistory { population: analysis.population.clone() },
            assessments: &analysis.assessments,
            locked: &analysis.locked,
            limitations: limitation_reasons(&analysis.limitations),
            catalog_inputs,
        })
    }

    pub fn assess_report(
        &mut self,
        scope: DerivedFindingScope,
        report: &Report,
        limitations: &[CollectedAnalysisLimitation],
        catalog_inputs: &[u16],
    ) -> Result<()> {
        self.evaluations.record(AssessedChecks {
            owner: self.engine.owner(),
            input: 0,
            scope,
            assessments: &report.assessments,
            locked: &report.locked,
            limitations: limitation_reasons(limitations),
            catalog_inputs,
        })
    }

    pub fn record_counter_gap(&mut self, limitations: Vec<CollectedAnalysisLimit>) -> Result<()> {
        self.evaluations.record(AssessedChecks {
            owner: self.engine.owner(),
            input: 0,
            scope: DerivedFindingScope::StatementCounters,
            assessments: &[],
            locked: &[],
            limitations,
            catalog_inputs: &[],
        })
    }

    pub fn finding(
        &self,
        database: Option<IncidentDatabaseSelector>,
        finding: Finding,
        inputs: Vec<DiagnosticEvidenceRef>,
        query: Option<DerivedQuery>,
    ) -> DerivedFinding {
        DerivedFinding {
            advice_engine: None,
            analysis_id: self.description.analysis_id.clone(),
            database,
            display: self.description.display.clone(),
            finding,
            inputs,
            query,
            cause: None,
            guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
        }
    }
}

fn limitation_reasons(limitations: &[CollectedAnalysisLimitation]) -> Vec<CollectedAnalysisLimit> {
    let mut reasons = Vec::new();
    for limitation in limitations {
        if !reasons.contains(&limitation.reason) {
            reasons.push(limitation.reason);
        }
    }
    reasons
}
