//! Test-only admission and plan construction shared by both Workspace test targets.
pub mod cases;
pub mod recorded;
use culprit_core::telemetry::{CollectionDescription, NativeRange, ObservationReferences, TelemetryRecord};
use culprit_plans::PlanReadError;
use culprit_protocol::ReferenceCoverage;
use std::sync::OnceLock;

use culprit_core::{Report, ResolvedReport, ResolvedSnapshot, SnapshotDraft as Snapshot, engines::PlanView};
use culprit_model::{EngineId, ResolvedEngine, Roster};
use culprit_portable_roster::BuiltinPlan as Plan;

pub struct NativeCases;

impl culprit_evidence::analytical::test_support::retained::FixtureBinding for NativeCases {
    type Domain = NativeRange;

    fn owner(id: &culprit_model::EngineId) -> culprit_model::ResolvedEngine {
        culprit_portable_roster::builtin_subset(std::slice::from_ref(id)).unwrap().require(id).unwrap()
    }

    fn references(source: &CollectionDescription, records: &[TelemetryRecord]) -> ReferenceCoverage {
        records.iter().collect::<ObservationReferences>().coverage(true, Some(source))
    }
}

pub type ReadOnlyFixture = culprit_evidence::analytical::test_support::read_only::ReadOnlyFixture<NativeCases>;
pub type Recovery = culprit_evidence::analytical::test_support::retained::Recovery<NativeCases>;

pub fn fixture_roster() -> &'static Roster {
    static ROSTER: OnceLock<Roster> = OnceLock::new();
    ROSTER.get_or_init(culprit_portable_roster::builtin_roster)
}

pub fn fixture_engine(id: impl std::borrow::Borrow<EngineId>) -> ResolvedEngine {
    fixture_roster().require(id.borrow()).unwrap()
}

/// Use the same owner-specific private presentation as the front doors when pinning fixture SQL.
pub fn granted_advice(engine: &EngineId, sql: Option<&culprit_model::AdviceSql>) -> Option<String> {
    let sql = sql?;
    let owner = fixture_engine(engine);
    Some(
        culprit_model::present_advice(sql, culprit_model::AdviceDisclosure::Granted, owner.dialect(), owner.grammar())
            .expect("fixture advice must render under its owner"),
    )
}

pub fn granted_suggested(engine: &EngineId, sql: Option<&culprit_model::SuggestedSql>) -> Option<String> {
    let sql = sql?;
    let owner = fixture_engine(engine);
    Some(
        culprit_model::present_suggested(
            sql,
            culprit_model::AdviceDisclosure::Granted,
            owner.dialect(),
            owner.grammar(),
        )
        .expect("fixture SQL must render under its owner"),
    )
}

pub fn admit_snapshot(snapshot: &Snapshot) -> ResolvedSnapshot<'_> {
    ResolvedSnapshot::resolve(snapshot, fixture_roster()).unwrap()
}

pub fn admit_report(report: &Report) -> ResolvedReport<'_> {
    ResolvedReport::resolve(report, fixture_roster()).unwrap()
}

pub fn admit_plan(plan: &Plan) -> PlanView<'_> {
    culprit_core::engines::PlanView::resolve(plan, fixture_roster()).unwrap()
}

pub fn analyze_fixture(snapshot: Snapshot) -> Report {
    let roster = fixture_roster();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap()
}

pub fn fixture_plan_diff(before: &Plan, before_name: &str, after: &Plan, after_name: &str) -> culprit_plans::PlanDiff {
    crate::plan_io::compare(
        (admit_plan(before).wire(), before_name),
        (admit_plan(after).wire(), after_name),
        culprit_plans::CompareCatalogs::default(),
        fixture_roster(),
    )
    .unwrap()
}

pub fn fixture_plan_file(
    plan: &Plan,
    title: &str,
    format: culprit_model::plan::export::ExportFormat,
    options: &culprit_model::plan::export::ExportOptions,
    exported_at: &str,
) -> culprit_model::error::Result<culprit_model::plan::export::ExportFile> {
    culprit_plans::export_plan_in(
        admit_plan(plan).wire(),
        title,
        format,
        options,
        exported_at,
        crate::plan_io::scope(fixture_roster()),
    )
}

pub fn fixture_diff_file(
    (before, before_name): (&Plan, &str),
    (after, after_name): (&Plan, &str),
    format: culprit_model::plan::export::ExportFormat,
    options: &culprit_model::plan::export::ExportOptions,
    exported_at: &str,
) -> culprit_model::error::Result<culprit_model::plan::export::ExportFile> {
    culprit_plans::export::export_diff_in(
        (before, before_name),
        (after, after_name),
        culprit_plans::CompareCatalogs::default(),
        format,
        options,
        exported_at,
        crate::plan_io::scope(fixture_roster()),
    )
}

pub fn parse_plan_fixture(text: &str) -> culprit_model::error::Result<Plan> {
    crate::plan_io::read(text, fixture_roster()).map_err(PlanReadError::into_error)
}

pub fn parse_native_plan_fixture(text: &str, engine: EngineId) -> culprit_model::error::Result<Plan> {
    culprit_plans::read_plan_in(
        text,
        culprit_plans::PlanSource::Retained(&(fixture_engine(engine)).id()),
        false,
        crate::plan_io::scope(fixture_roster()),
        |_, _| {},
    )
    .map_err(PlanReadError::into_error)
}

/// Rebind a synthetic portable fixture whose fields are valid for either owner.
pub fn plan_with_owner(plan: &Plan, engine: EngineId) -> Plan {
    let mut portable = plan.portable().clone();
    portable.engine = engine;
    Plan::new(portable).unwrap()
}

pub fn unary_plan_fields(plan: &Plan, depth: usize) -> culprit_model::plan::PortablePlan {
    assert!(depth > 0);
    let mut leaf = plan.root.clone();
    leaf.children.clear();
    let mut portable = plan.portable().clone();
    portable.root = leaf.clone();
    for level in 1..depth {
        let mut parent = leaf.clone();
        parent.id = leaf.id + level as u32;
        parent.children.push(portable.root);
        portable.root = parent;
    }
    portable
}
