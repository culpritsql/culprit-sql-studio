//! Supply admitted statement and catalog evidence to the portable workload diagnosis.

use super::{
    Category, CheckInfo, Finding, LockHolder, QueryStat, check_query_plan, find_lock_holder_in, heavy_share,
    query_handle, query_handle_of, t,
};
use crate::SnapshotDraft as Snapshot;
use crate::{
    ResolvedSnapshot,
    analysis::{evidence::Requirement as Evidence, plan_presentation::PlanInput},
};
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::heavy_query::{self as portable, HeavyDiagnosis, Observations, RewriteCatalog, StatementPlan};
use culprit_checks::indexes::AdmittedCatalog;
use culprit_model::{
    ReadUnit,
    engine_access::{CheckPlans, EngineAccess},
};

#[cfg(test)]
mod tests;

pub(crate) use portable::{IdleKind, StatementKind};
pub fn heavy_query_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse("heavy-query").expect("declared check ID"),
        title: t!("check.heavy_query.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.heavy_query.info.description"),
    }
}

check!(
    HeavyQueryCheck: heavy_query_info, kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Work)],
);

#[cfg(test)]
pub(crate) fn heavy_query(snapshot: &Snapshot) -> Vec<Finding> {
    super::super::test_kit_run(&HeavyQueryCheck, snapshot)
}

pub(crate) fn bind<'a>(
    source: ResolvedSnapshot<'a>,
    catalog: AdmittedCatalog<'a>,
) -> culprit_model::Result<HeavyDiagnosis<'a>> {
    let plans = source.plans();
    culprit_check_kit::statement_handle::verify_plan_rows(catalog.base(), source.wire().queries())?;
    Ok(HeavyDiagnosis::bind(
        culprit_model::CheckId::parse(portable::ID).expect("declared check ID"),
        plans,
        catalog,
        Box::new(Readings { snapshot: source.wire(), access: source.access(), plans, policies: source.policies() }),
        query_handle_of,
        super::recorded_waits::wait_source_label,
        crate::native_spec(source.engine()).waits().history,
    ))
}

fn run(source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let catalog = crate::analysis::indexes::diagnosis::admitted_catalog(source, scan)?;
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, catalog)?)
}

struct Readings<'a> {
    snapshot: &'a Snapshot,
    access: EngineAccess,
    plans: CheckPlans<'a>,
    policies: &'a culprit_check_kit::engine_policy::AnalysisPolicies,
}

impl Observations for Readings<'_> {
    fn plan(&self, position: usize) -> Option<StatementPlan> {
        let query = self.snapshot.queries().get(position)?;
        let input = check_query_plan(query, Some(self.plans))?;
        let key_lookups =
            crate::analysis::plan_advice::catalog_advice(self.snapshot, query, input, Some(self.access), self.policies)
                .working_lookup();
        Some(StatementPlan { policy: input.policy(), key_lookups })
    }

    fn rules(&self) -> &'static culprit_check_kit::engine_policy::PlanAnalysisPolicy {
        self.policies.plan_for_engine(self.access.resolved())
    }

    fn permits_table(&self, schema: &str, table: &str) -> bool {
        crate::native_spec(self.access.resolved()).permits_table_index_advice(self.snapshot, schema, table)
    }

    fn lock_holder(&self, position: usize) -> LockHolder {
        find_lock_holder_in(self.snapshot, &self.snapshot.queries()[position], None, self.access.profile())
    }
}

pub(super) fn idle_time(snapshot: &Snapshot, q: &QueryStat, read_unit: ReadUnit) -> Option<portable::Idle> {
    portable::idle_time(super::recorded_waits::wait_source(snapshot), q, read_unit)
}

pub(crate) fn idle_kind_in(
    snapshot: &Snapshot,
    query: &QueryStat,
    profile: &culprit_model::Profile,
) -> Option<IdleKind> {
    idle_time(snapshot, query, profile.statement_metrics().reads).map(|idle| idle.kind())
}

pub(crate) fn title_with_cost(
    snapshot: &Snapshot,
    q: &QueryStat,
    share: f64,
    cost: &culprit_model::i18n::Message,
    engine: Option<EngineAccess>,
    plans: Option<CheckPlans<'_>>,
) -> Option<culprit_model::i18n::Message> {
    if (heavy_share(snapshot, q).min(1.0) - share).abs() >= 1e-9 {
        return None;
    }
    let profile = engine?.profile();
    let kind = portable::statement_kind(&q.text, profile, check_query_plan(q, plans).map(PlanInput::portable));
    let idle = idle_time(snapshot, q, profile.statement_metrics().reads);
    let reads_and_rows =
        (kind == StatementKind::Read).then(|| q.reads_per_execution().zip(q.rows_per_execution())).flatten();
    portable::title_with_cost_message(
        cost,
        &query_handle(q),
        reads_and_rows,
        idle.as_ref(),
        crate::analysis::query_stopped(snapshot, q).is_some(),
        profile,
    )
}

pub(crate) fn late_filter_rewrite_in(
    snapshot: &Snapshot,
    q: &QueryStat,
    input: PlanInput<'_>,
    engine: Option<EngineAccess>,
) -> Option<culprit_model::plan::PlanInsight> {
    let qualified =
        engine.is_some_and(|access| crate::analysis::evidence::index_catalog_in(snapshot, access).is_none());
    let catalog = RewriteCatalog {
        plan: input.policy().plan,
        database: &snapshot.server.database,
        indexes: snapshot.indexes.iter().map(crate::analysis::indexes::diagnosis::search_index),
        qualified,
    };
    let plan = input.portable();
    catalog.late_filter_rewrite(q, plan, StatementKind::for_plan(&q.text, plan))
}

#[cfg(test)]
pub(crate) fn slow_log_only(snapshot: &Snapshot) -> bool {
    snapshot.workload.as_ref().is_some_and(|w| w.kind() == Some(culprit_model::WorkloadKind::SlowLog))
}
