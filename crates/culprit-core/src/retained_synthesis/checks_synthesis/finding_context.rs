//! One admitted snapshot per report supplies every disclosure projection.
//! Each source binds its own evidence to the unredacted finding.
use super::{Finding, ReportPartsBuilder, ResolvedSnapshot, Result, RetainedAccess};
use crate::{
    Report, analysis::cases::with_its_case, retained_synthesis::collected_evidence::storage_use::StorageUsers,
};
use culprit_checks::{
    case::RowsOfFinding,
    cause::{self, Places},
    ledger::{ReadInterval, page_of_levels},
};
use culprit_evidence::original_projection::finding::{FindingEvidence, FindingRows};
use culprit_model::{
    derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation},
    ledger::EarlierPages,
};
use culprit_protocol::{
    AnalyzedHour, AssessedChecks, EvaluationSink,
    blocking::SeenWait,
    derived_diagnosis::{DerivedFindingScope, JUDGED_INPUT, participants::DerivedWhen},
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
    /// For later hours to be compared with.
    pub hours: Vec<AnalyzedHour>,
    /// The database or the server that the original is about, and when it was read.
    pub read: ReadInterval,
    /// The server that the database runs on, if the original names it.
    pub server: Option<String>,
    /// The waits that polls saw in the time of the primary, with the recorded queries of everybody who took part.
    pub seen: Vec<SeenWait>,
    /// Who used a storage that was slow, if the primary shows one and a history beside it can say so.
    pub storage_users: Option<StorageUsers>,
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
            input: JUDGED_INPUT,
            scope,
            assessments: &report.assessments,
            locked: &report.locked,
            limitations: limitation_reasons(limitations),
            catalog_inputs,
        })?;
        self.evaluated = true;
        if self.earlier.is_some() {
            let limits = report.assessments.iter().flat_map(|assessment| &assessment.limits);
            let page = page_of_levels(self.read.clone(), &limits.cloned().collect::<Vec<_>>())?;
            self.hours.extend(page.map(AnalyzedHour::from));
        }
        let snapshot = ResolvedSnapshot::open(&report.snapshot, self.engine.roster(), self.engine.owner())?;
        for finding in &report.findings {
            let FindingEvidence { text, measured, links } = evidence(finding)?;
            let public = crate::redact::redact_finding_in(finding, &snapshot)?;
            let places = Places { own: &self.read.scope, server: self.server.as_deref() };
            let identity = cause::identify(places, finding, |id| {
                let queries = &report.snapshot.workload.as_ref()?.queries;
                queries.iter().find(|query| query.id == id).map(Into::into)
            })?;
            let rule = self.pipeline.responsible(&finding.check)?;
            let users = self.storage_users.as_ref().map(|users| users.of(&finding.facts.base.used_storage));
            let rows = RowsOfFinding { text, measured, used_storage: users.transpose()?.unwrap_or_default() };
            let (projected, case) = with_its_case(public, rows, &self.looked_at, rule, &self.seen)?;
            self.rows.admit(finding, identity, projected, case, links)?;
        }
        Ok(())
    }

    pub fn record_counter_gap(&mut self, limitations: Vec<CollectedAnalysisLimit>) -> Result<()> {
        self.evaluations.record(AssessedChecks {
            owner: self.engine.owner(),
            input: JUDGED_INPUT,
            scope: DerivedFindingScope::StatementCounters,
            assessments: &[],
            locked: &[],
            limitations,
            catalog_inputs: &[],
        })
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
