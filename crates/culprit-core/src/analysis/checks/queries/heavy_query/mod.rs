//! Supply admitted statement and catalog evidence to the portable workload diagnosis.

use super::{
    Category, CheckInfo, Finding, LockHolder, QueryStat, check_query_plan, find_lock_holder_in, first_verb,
    heavy_share, index_work_is_material, inserts_repeatable_key, is_monitoring_query_for_check, is_monitoring_query_in,
    main_statement, names_table, predicate_columns, query_handle, query_handle_of, scan_groups_in, since_phrase_in,
    squeeze, t, write_targets_with,
};
use crate::SnapshotDraft as Snapshot;
use crate::{
    ResolvedSnapshot,
    analysis::{evidence::Requirement as Evidence, plan_presentation::PlanInput},
};
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::{
    heavy_query::{self as portable, Catalog, ExaminedWait, HeavyDiagnosis, Observations, QueryProof, TriggerEvent},
    indexes::filter_groups::PredicateColumns,
};
use culprit_model::{
    ReadUnit,
    engine_access::{CheckPlans, EngineAccess},
};
use culprit_mssql::statistics_maintenance_table;
use culprit_portable_roster::BuiltinPlan as Plan;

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

pub(crate) fn bind<'a>(source: ResolvedSnapshot<'a>, base: &culprit_model::SnapshotBase) -> HeavyDiagnosis<'a> {
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let snapshot = source.wire();
    let positions = snapshot
        .queries()
        .iter()
        .enumerate()
        .filter_map(|(position, query)| (!is_monitoring_query_for_check(query, plans)).then_some(position))
        .collect();
    HeavyDiagnosis::bind(
        culprit_model::CheckId::parse(portable::ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), positions),
        Box::new(Readings {
            snapshot,
            access: EngineAccess::admitted(source.engine()),
            plans,
            policies: source.policies(),
        }),
        query_handle_of,
        super::recorded_waits::wait_source_label,
        crate::native_spec(source.engine()).interval_history_policy(),
    )
}

fn run(source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    super::super::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

struct Readings<'a> {
    snapshot: &'a Snapshot,
    access: EngineAccess,
    plans: CheckPlans<'a>,
    policies: &'a culprit_check_kit::engine_policy::AnalysisPolicies,
}

impl Readings<'_> {
    fn read_query(&self, position: usize, query: &QueryStat) -> QueryProof {
        let engine = self.access;
        let snapshot = self.snapshot;
        let profile = engine.profile();
        let plan = check_query_plan(query, Some(self.plans));
        let kind = kind_of_with_plan(query, plan.map(PlanInput::wire));
        let verb = first_verb(main_statement(&query.text)).map(|(_, verb)| verb);
        let cheap_plan = plan.is_some_and(|input| {
            crate::analysis::plan_runs::runs_cheaply_in(input, query, profile.statement_metrics().reads)
        });
        let mut proof = QueryProof {
            position,
            plan_policy: plan.map(PlanInput::policy),
            cheap_plan,
            kind: Some(kind),
            verb,
            statistics_maintenance: statistics_maintenance_table(&query.text).is_some(),
            session_statement: culprit_model::sql::is_session_statement(&query.text),
            counter: super::chatty_query::counter_kind(query, profile),
            triggers: (kind == StatementKind::Write).then(|| target_table_triggers(snapshot, query, profile)).flatten(),
            ..Default::default()
        };
        if let Some(input) = plan {
            proof.indexable_scans = scan_groups_in(snapshot, engine, Some(self.plans))
                .iter()
                .flat_map(|group| &group.queries)
                .filter_map(|(candidate, step)| (candidate.id == query.id).then_some(*step))
                .collect();
            proof.key_lookups = key_lookups(snapshot, query, input, engine, self.plans, self.policies);
            proof.material_index_work = index_work_is_material(snapshot, &[query]);
        }
        if kind == StatementKind::Write {
            let targets = write_targets_with(query, plan.map(PlanInput::wire), || engine.grammar());
            if let Some(table) = targets
                .into_iter()
                .find_map(|name| snapshot.tables.iter().find(|table| names_table(&name, &table.schema, &table.name)))
            {
                proof.repeats_insert_key = verb == Some("insert") && inserts_repeatable_key(snapshot, query, table);
                proof.unused_indexes = snapshot
                    .indexes_on(&table.schema, &table.name)
                    .filter(|index| crate::analysis::indexes::is_unused_in(snapshot, index, profile))
                    .map(|index| index.name.clone())
                    .collect();
            }
        }
        proof
    }
}

impl Observations for Readings<'_> {
    fn read(&self, position: usize) -> QueryProof {
        self.read_query(position, &self.snapshot.queries()[position])
    }
    fn lock_holder(&self, position: usize) -> LockHolder {
        find_lock_holder_in(self.snapshot, &self.snapshot.queries()[position], None, self.access.profile())
    }
    fn predicate_columns(&self) -> fn(&str) -> PredicateColumns {
        predicate_columns
    }
    fn index_epoch(&self) -> String {
        since_phrase_in(self.snapshot, self.access)
    }
    fn catalog_has_index_evidence(&self) -> bool {
        crate::analysis::evidence::index_catalog_in(self.snapshot, self.access).is_none()
    }
}

fn key_lookups(
    snapshot: &Snapshot,
    query: &QueryStat,
    input: PlanInput<'_>,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Option<culprit_model::plan::PlanInsight> {
    let owner = plans.roster().require(&input.admitted_view().id()).ok()?;
    let rule = crate::native_spec(owner).key_lookup_rule()?;
    let working = culprit_plans::insights::working_step_in(input.portable())?;
    if !crate::analysis::plan_presentation::insights_in(input)
        .is_ok_and(|insights| insights.items.iter().any(|item| item.rule == rule && item.nodes.contains(&working.id)))
    {
        return None;
    }
    crate::analysis::plan_advice::catalog_insights_with_policies(snapshot, query, input, Some(engine), policies)
        .into_iter()
        .find(|item| item.rule == rule && item.nodes.contains(&working.id))
}

pub(crate) fn statement_kind(text: &str) -> StatementKind {
    let lower = squeeze(culprit_model::sql::without_parameter_list(text));
    portable::statement_kind(&lower, main_statement(&lower))
}

pub(crate) fn kind_of_with_plan(q: &QueryStat, plan: Option<&Plan>) -> StatementKind {
    let kind = statement_kind(&q.text);
    let locks_rows = plan.is_some_and(|p| p.nodes().iter().any(|n| n.op.eq_ignore_ascii_case("LockRows")));
    if matches!(kind, StatementKind::Read | StatementKind::Aggregate) && locks_rows {
        StatementKind::Locking
    } else {
        kind
    }
}

impl ExaminedWait for crate::WaitStat {
    fn native_label(&self) -> Option<&str> {
        self.wait_type.as_deref()
    }
}

pub(super) fn idle_time(snapshot: &Snapshot, q: &QueryStat, read_unit: ReadUnit) -> Option<portable::Idle> {
    portable::idle_time(
        super::recorded_waits::wait_source(snapshot),
        q,
        read_unit,
        q.temporary_work.as_ref().is_none_or(|work| work.has_measurements() && !work.has_observed_work()),
    )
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
    let kind = kind_of_with_plan(q, check_query_plan(q, plans).map(PlanInput::wire));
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
    if is_monitoring_query_in(q, input) {
        return None;
    }
    let kind = kind_of_with_plan(q, q.plan.as_ref().filter(|plan| plan.engine == input.admitted_view().id()));
    if !matches!(kind, StatementKind::Read | StatementKind::Aggregate) {
        return None;
    }
    let qualified =
        engine.is_some_and(|access| crate::analysis::evidence::index_catalog_in(snapshot, access).is_none());
    let indexes = snapshot.indexes.iter().cloned().map(Into::into).collect::<Vec<_>>();
    let catalog = Catalog {
        plan: input.policy().plan,
        database: &snapshot.server.database,
        indexes: &indexes,
        qualified,
        predicate_columns,
    };
    portable::late_filter_rewrite(&catalog, q.rows_handled_per_execution(), input.portable(), kind)
}

#[cfg(test)]
pub(crate) fn slow_log_only(snapshot: &Snapshot) -> bool {
    snapshot.workload.as_ref().is_some_and(|w| w.kind() == Some(culprit_model::WorkloadKind::SlowLog))
}

fn target_table_triggers(
    snapshot: &Snapshot,
    q: &QueryStat,
    profile: &culprit_model::Profile,
) -> Option<(String, TriggerEvent, Vec<String>)> {
    let verb = first_verb(main_statement(&q.text)).map(|(_, v)| v)?;
    let (wanted, event): (&[char], TriggerEvent) = match verb {
        "insert" => (&['I'], TriggerEvent::Insert),
        "update" => (&['U'], TriggerEvent::Update),
        "delete" => (&['D'], TriggerEvent::Delete),
        "merge" | "replace" => (&['I', 'U', 'D'], TriggerEvent::Write),
        _ => return None,
    };
    let target = culprit_model::sql::tables_in_for_grammar(&q.text, profile.grammar()).into_iter().next()?;
    let leaf = target.rsplit('.').next().unwrap_or(&target);
    let table = snapshot.tables.iter().find(|t| t.name.eq_ignore_ascii_case(leaf))?;
    let storage = table.storage.as_ref()?;
    let mut names: Vec<String> = storage
        .parsed_options()
        .triggers()
        .filter(|(_, events)| events.is_empty() || wanted.iter().any(|w| events.contains(*w)))
        .map(|(name, _)| name.to_string())
        .collect();
    names.sort();
    names.dedup();
    (!names.is_empty()).then_some((table.name.clone(), event, names))
}
