use std::sync::OnceLock;

use culprit_core::{
    EngineId, Plan, Report, ResolvedEngine, ResolvedReport, ResolvedSnapshot, Roster, Snapshot, engines::PlanView,
};

pub(crate) fn fixture_roster() -> &'static Roster {
    static ROSTER: OnceLock<Roster> = OnceLock::new();
    ROSTER.get_or_init(culprit_portable_roster::builtin_roster)
}

pub(crate) fn fixture_engine(id: impl std::borrow::Borrow<EngineId>) -> ResolvedEngine {
    fixture_roster().require(id.borrow()).unwrap()
}

pub(crate) fn admit_snapshot(snapshot: &Snapshot) -> ResolvedSnapshot<'_> {
    ResolvedSnapshot::resolve(snapshot, fixture_roster()).unwrap()
}

pub(crate) fn admit_report(report: &Report) -> ResolvedReport<'_> {
    ResolvedReport::resolve(report, fixture_roster()).unwrap()
}

pub(crate) fn admit_plan(plan: &Plan) -> PlanView<'_> {
    culprit_plans::admission::PlanRoster::new(fixture_roster(), &[]).open(plan).unwrap()
}

pub(crate) fn analyze_fixture(snapshot: Snapshot) -> Report {
    let roster = fixture_roster();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    culprit_checks::analyze_admitted(snapshot, &[], roster, owner).unwrap()
}

pub(crate) fn fixture_plan_diff(
    before: &Plan,
    before_name: &str,
    after: &Plan,
    after_name: &str,
) -> culprit_plans::PlanDiff {
    culprit_plans::plan_diff_for_views(
        admit_plan(before),
        before_name,
        admit_plan(after),
        after_name,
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
    culprit_plans::export::export_plan_in(admit_plan(plan), title, format, options, exported_at)
}

pub(crate) fn fixture_diff_file(
    (before, before_name): (&Plan, &str),
    (after, after_name): (&Plan, &str),
    format: culprit_core::export::ExportFormat,
    options: &culprit_core::export::ExportOptions,
    exported_at: &str,
) -> culprit_core::Result<culprit_core::export::ExportFile> {
    culprit_plans::export::export_diff_in(
        (admit_plan(before), before_name),
        (admit_plan(after), after_name),
        culprit_plans::CompareCatalogs::default(),
        format,
        options,
        exported_at,
        fixture_roster(),
    )
}

pub(crate) fn parse_plan_fixture(text: &str) -> culprit_core::Result<Plan> {
    use culprit_plans::admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanRoster};
    PlanRoster::new(fixture_roster(), BUILTIN_PLAN_FORMATS)
        .parse(text, None, |_, _| {})
        .map_err(PlanReadError::into_error)
}

pub(crate) fn parse_native_plan_fixture(text: &str, engine: EngineId) -> culprit_core::Result<Plan> {
    use culprit_plans::admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanRoster};
    PlanRoster::new(fixture_roster(), BUILTIN_PLAN_FORMATS)
        .parse_retained(text, fixture_engine(engine), |_, _| {})
        .map_err(PlanReadError::into_error)
}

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
