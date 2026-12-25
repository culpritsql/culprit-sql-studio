//! One admitted snapshot per report supplies every disclosure projection.
//! Each source binds its own evidence to the unredacted finding.
use super::{Finding, ReportPartsBuilder, ResolvedSnapshot, Result, RetainedAccess};
use crate::Report;
use culprit_checks::{case, work_share::room::make_room};
use culprit_evidence::original_projection::finding::{FindingEvidence, FindingRows};
use culprit_model::{
    derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation},
    ledger::{AnalyzedHour, EarlierPages},
};
use culprit_protocol::{
    AssessedChecks, DiagnosticEvidenceRef, EvaluationSink,
    derived_diagnosis::{DefinedQuery, DerivedCase, DerivedFindingScope, participants::DerivedWhen},
};

pub(super) struct FindingContext<'a> {
    pub pipeline: &'a dyn ReportPartsBuilder,
    pub engine: RetainedAccess<'a>,
    pub rows: FindingRows<'a, Finding>,
    /// The time from which the analysis has its evidence.
    pub looked_at: DerivedWhen,
    pub evaluated: bool,
    pub evaluations: &'a mut dyn EvaluationSink,
    pub earlier: Option<&'a EarlierPages>,
    pub hours: Vec<AnalyzedHour>,
}

impl FindingContext<'_> {
    pub fn project(
        &mut self,
        scope: DerivedFindingScope,
        report: &Report,
        limitations: &[CollectedAnalysisLimitation],
        catalog_inputs: &[u16],
        mut evidence: impl FnMut(&Finding) -> Result<FindingEvidence>,
    ) -> Result<()> {
        self.evaluations.record(AssessedChecks {
            owner: self.engine.owner(),
            input: 0,
            scope,
            assessments: &report.assessments,
            locked: &report.locked,
            limitations: limitation_reasons(limitations),
            catalog_inputs,
        })?;
        self.evaluated = true;
        let snapshot = ResolvedSnapshot::open(&report.snapshot, self.engine.roster(), self.engine.owner())?;
        for finding in &report.findings {
            let FindingEvidence { text, measured, links } = evidence(finding)?;
            let public = crate::redact::redact_finding_in(finding, &snapshot)?;
            let (projected, case) = with_its_case(public, text, measured, &self.looked_at)?;
            self.rows.admit(finding, projected, case, links)?;
        }
        Ok(())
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
}

/// The case has the statement with its queries and shares, so the finding doesn't have them a second time.
pub(super) fn with_its_case(
    mut finding: Finding,
    text: Option<DefinedQuery>,
    measured: Option<DiagnosticEvidenceRef>,
    looked_at: &DerivedWhen,
) -> Result<(Finding, DerivedCase)> {
    make_room(&mut finding, &case::has_room_for);
    let case = case::of_finding(&finding, &finding.facts.base, text, measured, looked_at)?;
    finding.facts.base.recorded_statement = None;
    finding.facts.base.query_had_the_trouble = false;
    Ok((finding, case))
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
