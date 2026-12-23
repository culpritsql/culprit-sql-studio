//! A scan small enough to read, and the findings a rule is given.
use culprit_check_kit::test_support::{FixtureScan, ScanFixture, profile::QUALIFIED_PROFILE};
use culprit_model::{
    CheckId, FindingId, Severity,
    finding::{Category, Confidence, ElapsedTimeExplanation, Finding, FindingFacts, FindingRole, Subject, SubjectKind},
    plan::{PlanNode, PortablePlan},
    refinement::RefinementDecision,
    workload::QueryStat,
};

use super::{RefineContext, RefineHost, RefinePolicy, RefineSnapshot, RefinementInputs};

pub(super) use culprit_model::SnapshotBaseFields as Snapshot;

/// Two statements that shared a day of database time.
pub(super) fn snapshot() -> Snapshot {
    let busy = |query: &mut QueryStat| {
        query.executions = 100.0;
        query.total_time_ms = 1_000_000.0;
        query.mean_time_ms = 10_000.0;
    };
    let fixture = ScanFixture::of(&QUALIFIED_PROFILE)
        .workload(|workload| workload.window_hours = Some(24.0))
        .table("orders", |table| table.schema = "shop".into())
        .query("orders-by-state", "SELECT id FROM shop.orders WHERE state = $1", busy)
        .query("orders-by-day", "SELECT id FROM shop.orders WHERE placed_at > $1", busy);
    let mut fields = None;
    fixture.with(|described| fields = Some(described.clone()));
    fields.unwrap()
}

pub(super) fn admit(snapshot: &Snapshot) -> FixtureScan {
    ScanFixture::of(&QUALIFIED_PROFILE).with(|fields| fields.clone_from(snapshot)).admit()
}

pub(super) fn queries(snapshot: &Snapshot) -> &[QueryStat] {
    &snapshot.workload.as_ref().unwrap().queries
}

pub(super) fn with_context<R>(snapshot: &Snapshot, read: impl FnOnce(&RefineContext<'_, Finding>) -> R) -> R {
    let fixture = admit(snapshot);
    let inputs = RefinementInputs::default();
    let host = RefineHost {
        statement_rules: Some(fixture.policies().plan_for_engine(fixture.engine())),
        ..RefineHost::portable()
    };
    read(&RefineContext::new(
        RefineSnapshot::from_base(fixture.base()),
        fixture.engine().spec(),
        Some(fixture.plans()),
        &inputs,
        host,
    ))
}

pub(super) fn refine(
    policy: RefinePolicy,
    snapshot: &Snapshot,
    findings: &mut Vec<Finding>,
) -> Vec<RefinementDecision> {
    with_context(snapshot, |cx| policy.apply(cx, findings))
}

/// A finding with the role and the claim on elapsed time that its check declares.
pub(super) fn finding(check: &str, key: &str, category: Category, subject: Subject) -> Finding {
    let role = match check {
        "heavy-query" => Some(FindingRole::HeavyQuery),
        "plan-regression" => Some(FindingRole::PlanRegression),
        "tuning-advice" => Some(FindingRole::TuningAdvice),
        "parameter-sensitive" => Some(FindingRole::ParameterSensitive),
        "filtered-scan" => Some(FindingRole::FilteredScan),
        "missing-index" => Some(FindingRole::MissingIndex),
        "unindexed-fk" => Some(FindingRole::UnindexedForeignKey),
        "regression" => Some(FindingRole::Regression),
        "stale-stats" => Some(FindingRole::StaleStats),
        _ => None,
    };
    let explains = ["plan-regression", "tuning-advice", "filtered-scan", "missing-index", "unindexed-fk"]
        .into_iter()
        .chain(["parameter-sensitive", "regression", "large-rows", "query-family"])
        .any(|direct| direct == check);
    let check = CheckId::parse(check).unwrap();
    Finding {
        id: FindingId::new(&check, key).unwrap(),
        check,
        category,
        severity: Severity::Low,
        actionability: Default::default(),
        confidence: Confidence::Medium,
        title: String::new(),
        summary: String::new(),
        subject,
        impact: Default::default(),
        metrics: Vec::new(),
        queries: Vec::new(),
        fix: None,
        verify: Vec::new(),
        verification_basis: Default::default(),
        caveats: Vec::new(),
        last_seen: None,
        inactive: false,
        facts: FindingFacts {
            refine_role: role,
            explains_elapsed_time: explains.then_some(ElapsedTimeExplanation::Direct),
            ..Default::default()
        },
    }
}

pub(super) fn subject(kind: SubjectKind, name: &str) -> Subject {
    Subject { kind, name: name.into() }
}

/// An estimated plan of one step on `shop.<table>`.
pub(super) fn plan(table: &str, change: impl FnOnce(&mut PlanNode)) -> PortablePlan {
    let mut plan = crate::tests::one_step_plan(table, culprit_model::plan::NodeKind::Scan, |node| {
        let relation = node.names.relation.as_mut().unwrap();
        relation.schema = Some(culprit_model::SqlIdent::new("shop").unwrap());
        node.object = Some(format!("shop.{table}"));
        change(node);
    });
    plan.engine = QUALIFIED_PROFILE.id.clone();
    plan
}
