//! The `filtered-scan` check: Heavy queries whose plan reads a large table in full and keeps only the rows matching a filter that no index supports.

use super::{
    Capability, Category, CheckInfo, Finding, Fix, IndexCatalogRows, IndexStat, IndexWriteCost, QueryStat, Severity,
    Snapshot, check_query_plan, diagnosis, index_write_cost, large_includes_in, lower_set, predicate_columns,
    query_impact, severity_for_time_of, supports_online_index_in, widen_fix_in,
};
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::indexed_app_queries;
use culprit_checks::indexes::{filter_groups::ScanGroup, filtered_scan as portable};
use culprit_model::t;

const ID: &str = "filtered-scan";

fn declared_id() -> culprit_model::CheckId {
    culprit_model::CheckId::parse(ID).expect("declared check ID")
}

pub fn filtered_scan_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = portable::declaration(declared_id());
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        category: Category::Indexes,
        title: t!("check.filtered_scan.info.title"),
        description: t!("check.filtered_scan.info.description"),
        engines: roster.engines().filter(|owner| declaration.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::QueryPlans],
    }
}

check!(
    FilteredScanCheck: filtered_scan_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Query(culprit_check_kit::evidence::requirements::QueryMeasure::Plans)],
);

/// The filtered-scan findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn filtered_scan(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        super::diagnosis::run_registered(
            ID,
            snapshot,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// Full scans of large tables that keep only rows matching a filter no index leads with, grouped by table and keys.
#[cfg(test)]
pub(crate) fn scan_groups(snapshot: &Snapshot) -> Vec<ScanGroup<'_>> {
    let roster = culprit_portable_roster::builtin_roster();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    scan_groups_in(snapshot, access, Some(crate::CheckEngines::Admitted(&roster).plans()))
}

pub(crate) fn scan_groups_in<'s>(
    snapshot: &'s Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<ScanGroup<'s>> {
    let admitted = indexed_app_queries(snapshot, access.profile())
        .filter_map(|(position, query)| Some((position, query, check_query_plan(query, plans)?)));
    select_scans(snapshot, access, admitted)
}

pub(super) fn select_scans<'s>(
    snapshot: &Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    admitted: impl Iterator<Item = (usize, &'s QueryStat, crate::analysis::plan_presentation::PlanInput<'s>)>,
) -> Vec<ScanGroup<'s>> {
    use culprit_checks::indexes::filter_groups::{self, PlanReading};
    let reading = admitted.filter_map(|(position, query, input)| {
        let share = query_impact(snapshot, &[query])?.share;
        Some(PlanReading { position, query, plan: input.wire().portable(), share })
    });
    let profile = access.profile();
    filter_groups::select(
        reading,
        profile.statement_metrics().reads == culprit_model::ReadUnit::RowsExamined,
        &FilterMeasurements { snapshot, access },
    )
}

struct FilterMeasurements<'a> {
    snapshot: &'a Snapshot,
    access: culprit_model::engine_access::EngineAccess,
}

impl culprit_checks::indexes::filter_groups::Measurements<QueryStat> for FilterMeasurements<'_> {
    fn query_id<'a>(&self, query: &'a QueryStat) -> &'a str {
        &query.id
    }
    fn original_indexed_view_input(&self, node: &culprit_model::plan::PlanNode) -> bool {
        culprit_plans::insights::original_indexed_view_input(self.access.profile().plan, node)
    }
    fn scan_target(&self, node: &culprit_model::plan::PlanNode) -> Option<(String, String)> {
        plan_target(self.snapshot, self.access.profile().plan, node)
    }
    fn permits_table(&self, schema: &str, table: &str) -> bool {
        crate::native_spec(self.access.resolved()).permits_table_index_advice(self.snapshot, schema, table)
    }
    fn scan_rows(&self, node: &culprit_model::plan::PlanNode, schema: &str, table: &str) -> Option<f64> {
        scan_rows(self.snapshot, node, schema, table)
    }
    fn measured_keeps_few(&self, query: &QueryStat, rows: f64) -> Option<bool> {
        measured_keeps_few(self.access.profile(), query, rows)
    }
    fn predicate_columns(&self, predicate: &str) -> culprit_checks::indexes::filter_groups::PredicateColumns {
        predicate_columns(predicate)
    }
    fn existing_leading_index(&self, schema: &str, table: &str, equality: &[String], keys: &[String]) -> bool {
        leading_index_exists(self.snapshot, schema, table, equality, keys)
    }
}

/// Rows a plan's scan reads. A scan of a filtered index reads only that index's rows, which the plan's estimate of
/// rows read gives; its table cardinality is the whole table's, and would make a scan of an empty filtered index (a
/// queue's "pending" rows, say) look like a read of every row. Any other scan is taken at the table's size: under a
/// TOP, the estimate of rows read assumes matches come early, which is exactly when a costly scan would hide.
pub(crate) fn scan_rows(
    snapshot: &Snapshot,
    node: &culprit_model::plan::PlanNode,
    schema: &str,
    table: &str,
) -> Option<f64> {
    portable::scan_rows_in(
        node,
        |name| {
            snapshot.indexes.iter().any(|i| {
                i.schema.eq_ignore_ascii_case(schema)
                    && i.table.eq_ignore_ascii_case(table)
                    && i.name.eq_ignore_ascii_case(name)
                    && i.filter.is_some()
            })
        },
        || snapshot.table(schema, table).and_then(|t| t.rows),
    )
}

fn measured_keeps_few(profile: &culprit_model::Profile, q: &QueryStat, table_rows: f64) -> Option<bool> {
    portable::measured_keeps_few_in(profile, q, table_rows)
}

/// Put what the runs measured of each scan's filter on the scan itself ([`culprit_core::plan::MEASURED_KEPT`]), where
/// they can say ([`measured_keeps_few`]): the share of the rows examined that the runs returned.
pub fn mark_measured_kept(snapshot: &mut Snapshot, engine: culprit_model::engine_access::EngineAccess) {
    let database = snapshot.server.database.clone();
    let tables = snapshot.tables.clone();
    let indexes = snapshot.indexes.clone();
    let Some(workload) = snapshot.workload.as_mut() else { return };
    portable::mark_measured_kept_plans(&mut workload.queries, &database, engine.profile(), |node, schema, table| {
        portable::scan_rows_in(
            node,
            |name| {
                indexes.iter().any(|i| {
                    i.schema.eq_ignore_ascii_case(schema)
                        && i.table.eq_ignore_ascii_case(table)
                        && i.name.eq_ignore_ascii_case(name)
                        && i.filter.is_some()
                })
            },
            || {
                tables
                    .iter()
                    .find(|t| t.schema.eq_ignore_ascii_case(schema) && t.name.eq_ignore_ascii_case(table))
                    .and_then(|t| t.rows)
            },
        )
    });
}

pub(crate) fn plan_target(
    snapshot: &Snapshot,
    policy: &culprit_model::PlanProfile,
    node: &culprit_model::plan::PlanNode,
) -> Option<(String, String)> {
    portable::plan_target_in(&snapshot.server.database, policy, node)
}

pub(crate) fn relation_target(snapshot: &Snapshot, name: &culprit_model::PlanRelationName) -> Option<(String, String)> {
    portable::relation_target_in(&snapshot.server.database, name)
}

/// A disabled index that would lead with the scan's columns ([`leading_index`]'s rule): the fix is to bring it back,
/// not to build its twin.
pub(crate) fn disabled_leading_index<'a>(snapshot: &'a Snapshot, g: &ScanGroup<'_>) -> Option<(usize, &'a IndexStat)> {
    let cols = predicate_columns(&g.predicate);
    let wanted: &[String] = if g.keys.len() > cols.equality.len() + cols.range.len().min(1) {
        &g.keys
    } else if cols.equality.is_empty() {
        g.keys.get(..1)?
    } else {
        &cols.equality
    };
    snapshot.indexes.iter().enumerate().find(|(_, i)| {
        let existing = i.key_names();
        i.schema.eq_ignore_ascii_case(&g.schema)
            && i.can_seek(&cols.equality)
            && i.table.eq_ignore_ascii_case(&g.table)
            && i.is_disabled
            && existing.len() >= wanted.len()
            && lower_set(&existing[..wanted.len()]) == lower_set(wanted)
    })
}

/// An index already leads with the equality columns: the scan has another cause (type mismatch, function on the column, stale stats).
pub(super) fn leading_index_exists(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    equality: &[String],
    keys: &[String],
) -> bool {
    leading_index(snapshot, schema, table, equality, keys).is_some()
}

/// The index that leads with the equality columns (or, without any, with the first key), in any order.
pub(crate) fn leading_index<'a>(
    snapshot: &'a Snapshot,
    schema: &str,
    table: &str,
    equality: &[String],
    keys: &[String],
) -> Option<&'a IndexStat> {
    let wanted = if equality.is_empty() { keys.get(..1)? } else { equality };
    snapshot.indexes.iter().find(|i| {
        let existing = i.key_names();
        i.schema.eq_ignore_ascii_case(schema)
            && i.can_seek(equality)
            && i.table.eq_ignore_ascii_case(table)
            && !i.is_disabled
            && existing.len() >= wanted.len()
            && lower_set(&existing[..wanted.len()]) == lower_set(wanted)
    })
}

pub(crate) fn filtered_scan_finding_id(group: &ScanGroup<'_>) -> Option<culprit_model::FindingId> {
    portable::filtered_scan_finding_id(&declared_id(), group)
}

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    let check = bind_filtered(source, scan.base());
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind_filtered<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &'a culprit_model::SnapshotBase,
) -> portable::FilteredCheck<'a, impl portable::Measurements<'a>> {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    portable::FilteredCheck::bind(base, PreparedFilter { snapshot, access, plans }, declared_id())
}

struct PreparedFilter<'a> {
    snapshot: &'a Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'a>,
}

impl<'a> portable::Measurements<'a> for PreparedFilter<'a> {
    fn groups(&self) -> Vec<ScanGroup<'a>> {
        scan_groups_in(self.snapshot, self.access, Some(self.plans))
    }

    fn impact(&self, group: &ScanGroup<'_>) -> Option<portable::QueryImpact> {
        let queries = diagnosis::native_queries(self.snapshot, group.positions())?;
        let impact = query_impact(self.snapshot, &queries)?;
        Some(portable::QueryImpact { share: impact.share, per_day_ms: impact.per_day_ms })
    }

    fn severity(&self, group: &ScanGroup<'_>, time_ms: f64, share: f64) -> Severity {
        diagnosis::native_queries(self.snapshot, group.positions())
            .map_or(Severity::Low, |queries| severity_for_time_of(self.snapshot, &queries, time_ms, share))
    }

    fn history(&self, position: usize) -> bool {
        self.snapshot
            .queries()
            .get(position)
            .is_some_and(|query| crate::analysis::query_is_history(self.snapshot, query))
    }

    fn disabled(&self, group: &ScanGroup<'_>) -> Option<usize> {
        disabled_leading_index(self.snapshot, group).map(|(position, _)| position)
    }

    fn relation_target(&self, relation: &culprit_model::PlanRelationName) -> Option<(String, String)> {
        relation_target(self.snapshot, relation)
    }

    fn omit_large(&self, schema: &str, table: &str, include: &mut Vec<String>) -> Option<culprit_model::i18n::Message> {
        large_includes_in(self.snapshot, self.access.id(), schema, table, include)
            .map(|note| note.message(schema, table))
    }

    fn create_sql(
        &self,
        schema: &str,
        table: &str,
        keys: &[String],
        include: &[String],
    ) -> Option<culprit_model::AdviceSql> {
        let profile = self.access.profile();
        let target = IndexCatalogRows::from_snapshot(self.snapshot).target(schema, table);
        let online = if supports_online_index_in(self.snapshot, profile) {
            culprit_model::dialect::grammar::Online::Yes
        } else {
            culprit_model::dialect::grammar::Online::No
        };
        target.create_index(profile, online, keys, include, None)
    }

    fn restore(&self, position: usize, include: &[String]) -> Fix {
        self.snapshot.indexes.get(position).map_or_else(
            || Fix { summary: t!("view.plan_advice.index.definitions_unavailable"), sql: None, cost: None },
            |index| widen_fix_in(self.snapshot, self.access, index, include),
        )
    }

    fn write_cost(&self, schema: &str, table: &str) -> Option<IndexWriteCost> {
        index_write_cost(self.snapshot, self.access, schema, table)
    }

    fn engine_cost(&self) -> Option<culprit_model::i18n::Message> {
        self.access
            .profile()
            .requires_sharding_for_index_catalog()
            .then(|| culprit_model::message!("common.new_index.ysql_cost"))
    }
}
