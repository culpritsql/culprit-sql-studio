use crate::analysis::checks::maintenance::*;
use crate::analysis::checks::pressure::kit::{self, ScanEvidence};
use crate::analysis::evidence::Requirement as Evidence;
use crate::telemetry::ClickHouseObservation;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement,
};
use culprit_clickhouse_knowledge::health::check::{Case, decision, select_cases, verdict, words};
use culprit_model::{CheckId, EngineRefusal, OwnerVisitor, Result, finding::DashboardSignalSlot};
use std::sync::LazyLock;

const ID: &str = "clickhouse-health";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Maintenance);
    declaration.applicability = Applicability::Engines(&[crate::engine_ids::CLICKHOUSE]);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ColumnarHealth);
    // Negative assessment still requires the upper observation-source coverage contract.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration
});

pub(crate) fn scan_evidence(
    snapshot: &Snapshot,
    origin: culprit_model::SectionProvenance,
) -> ScanEvidence<Vec<ClickHouseObservation>> {
    ScanEvidence::new(origin, crate::facts::clickhouse::observations(snapshot).cloned().collect())
}

fn has_clickhouse_observations(s: &Snapshot) -> bool {
    crate::facts::clickhouse::observations(s).next().is_some()
}

pub fn clickhouse_health_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("provider.clickhouse.check"),
        category: Category::Maintenance,
        engines: vec![crate::engine_ids::CLICKHOUSE],
        requires: vec![],
        description: t!("provider.clickhouse.check_description"),
    }
}
check!(
    ClickHouseHealthCheck: clickhouse_health_info,
    decide = cases,
    render = render,
    case<'s> = Case,
    evidence = &[Evidence::ObservedFn(has_clickhouse_observations, crate::telemetry::CLICKHOUSE_INCIDENT_SOURCES)],
);

pub(crate) struct ClickHouseHealthDiagnosis<'s> {
    pub evidence: &'s ScanEvidence<Vec<ClickHouseObservation>>,
}

impl Diagnosis for ClickHouseHealthDiagnosis<'_> {
    type Case<'s> = Case;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let observations = self.evidence.open(scan)?;
        let owner = scan.engine().id();
        OwnerVisitor::walk(observations, &mut |id| *id == owner).map_err(|_| EngineRefusal::InvalidSource)?;
        Ok(select_cases(scan.base().fields().workload.as_ref(), observations.iter().collect())
            .into_iter()
            .map(|case| decision(case, base_score))
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(ClickHouseHealthDiagnosis<'_>);

fn cases(snapshot: &Snapshot) -> Vec<Case> {
    select_cases(snapshot.workload.as_ref(), crate::facts::clickhouse::observations(snapshot).collect())
}

fn render(_: &Snapshot, case: Case) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    kit::legacy(&DECLARATION, decision(case, base_score), verdict, words)
}
