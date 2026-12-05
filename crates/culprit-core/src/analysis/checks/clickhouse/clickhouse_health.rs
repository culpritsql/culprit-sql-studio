use crate::analysis::checks::maintenance::*;
use crate::analysis::checks::pressure::kit::{self, ScanEvidence};
use crate::analysis::evidence::Requirement as Evidence;
use crate::telemetry::ClickHouseObservation;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words};
use culprit_clickhouse_knowledge::health::{
    self,
    check::{Case, decision, declaration, select_cases, verdict, words},
};
use culprit_model::{CheckId, EngineRefusal, OwnerVisitor, Result};

fn has_clickhouse_observations(s: &Snapshot) -> bool {
    crate::facts::clickhouse::observations(s).next().is_some()
}

pub fn clickhouse_health_info() -> CheckInfo {
    CheckInfo {
        id: CheckId::parse("clickhouse-health").expect("declared check ID"),
        title: health::title(),
        category: Category::Maintenance,
        engines: vec![crate::engine_ids::CLICKHOUSE],
        requires: vec![],
        description: health::description(),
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
        declaration()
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
    kit::legacy(declaration(), decision(case, base_score), verdict, words)
}
