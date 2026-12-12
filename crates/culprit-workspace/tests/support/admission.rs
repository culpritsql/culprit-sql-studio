use culprit_plans::PlanReadError;
use std::sync::OnceLock;

use culprit_core::{
    EngineId, Plan, Report, ResolvedEngine, ResolvedReport, ResolvedSnapshot, Roster, SnapshotDraft as Snapshot,
    engines::PlanView,
};

pub(crate) fn fixture_roster() -> &'static Roster {
    static ROSTER: OnceLock<Roster> = OnceLock::new();
    ROSTER.get_or_init(culprit_portable_roster::builtin_roster)
}

pub(crate) fn fixture_engine(id: impl std::borrow::Borrow<EngineId>) -> ResolvedEngine {
    fixture_roster().require(id.borrow()).unwrap()
}

/// Use the same owner-specific private presentation as the front doors when pinning fixture SQL.
pub(crate) fn granted_advice(engine: &EngineId, sql: Option<&culprit_model::AdviceSql>) -> Option<String> {
    let sql = sql?;
    let owner = fixture_engine(engine);
    Some(
        culprit_model::present_advice(sql, culprit_model::AdviceDisclosure::Granted, owner.dialect(), owner.grammar())
            .expect("fixture advice must render under its owner"),
    )
}

pub(crate) fn granted_suggested(engine: &EngineId, sql: Option<&culprit_model::SuggestedSql>) -> Option<String> {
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

pub(crate) fn admit_snapshot(snapshot: &Snapshot) -> ResolvedSnapshot<'_> {
    ResolvedSnapshot::resolve(snapshot, fixture_roster()).unwrap()
}

pub(crate) fn admit_report(report: &Report) -> ResolvedReport<'_> {
    ResolvedReport::resolve(report, fixture_roster()).unwrap()
}

pub(crate) fn admit_plan(plan: &Plan) -> PlanView<'_> {
    culprit_core::engines::PlanView::resolve(plan, fixture_roster()).unwrap()
}

pub(crate) fn analyze_fixture(snapshot: Snapshot) -> Report {
    let roster = fixture_roster();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap()
}

pub(crate) fn fixture_plan_diff(
    before: &Plan,
    before_name: &str,
    after: &Plan,
    after_name: &str,
) -> culprit_plans::PlanDiff {
    crate::plan_io::compare(
        (admit_plan(before).wire(), before_name),
        (admit_plan(after).wire(), after_name),
        culprit_plans::CompareCatalogs::default(),
        fixture_roster(),
    )
    .unwrap()
}

pub(crate) fn fixture_plan_file(
    plan: &Plan,
    title: &str,
    format: culprit_core::export::ExportFormat,
    options: &culprit_core::export::ExportOptions,
    exported_at: &str,
) -> culprit_core::Result<culprit_core::export::ExportFile> {
    culprit_plans::export_plan_in(
        admit_plan(plan).wire(),
        title,
        format,
        options,
        exported_at,
        crate::plan_io::scope(fixture_roster()),
    )
}

pub(crate) fn fixture_diff_file(
    (before, before_name): (&Plan, &str),
    (after, after_name): (&Plan, &str),
    format: culprit_core::export::ExportFormat,
    options: &culprit_core::export::ExportOptions,
    exported_at: &str,
) -> culprit_core::Result<culprit_core::export::ExportFile> {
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

pub(crate) fn parse_plan_fixture(text: &str) -> culprit_core::Result<Plan> {
    crate::plan_io::read(text, fixture_roster()).map_err(PlanReadError::into_error)
}

pub(crate) fn parse_native_plan_fixture(text: &str, engine: EngineId) -> culprit_core::Result<Plan> {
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
#[cfg(test)]
pub(crate) fn plan_with_owner(plan: &Plan, engine: EngineId) -> Plan {
    let mut portable = plan.portable().clone();
    portable.engine = engine;
    Plan::new(portable).unwrap()
}

#[cfg(test)]
pub(crate) fn unary_plan_fields(plan: &Plan, depth: usize) -> culprit_core::PortablePlan {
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
