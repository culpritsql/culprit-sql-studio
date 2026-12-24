//! The `filtered-scan` check: Heavy queries whose plan reads a large table in full and keeps only the rows matching a filter that no index supports.

use crate::analysis::checks::context::CheckContext;

#[cfg(test)]
use super::IndexStat;
use super::{Finding, Fix, IndexCatalogRows, Snapshot, check_query_plan, large_includes_in, widen_fix_in};
use culprit_checks::indexes::{filter_groups::ScanGroup, filtered_scan as portable};
use culprit_model::t;

check!(FilteredScanCheck: portable::DECLARATION, kit = run);

/// The filtered-scan findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn filtered_scan(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        super::diagnosis::run_registered(
            portable::DECLARATION.id.as_str(),
            snapshot,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// Full scans of large tables that keep only rows matching a filter no index leads with, grouped by table and keys.
#[cfg(test)]
pub(crate) fn scan_groups(snapshot: &Snapshot) -> Vec<ScanGroup<'_>> {
    let roster = culprit_portable_roster::builtin_roster();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    scan_groups_in(snapshot, access, Some(culprit_model::CheckEngines::Admitted(&roster).plans()))
}

pub(crate) fn scan_groups_in<'s>(
    snapshot: &'s Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<ScanGroup<'s>> {
    use culprit_checks::indexes::filter_groups::{self, PlanReading};
    let reading = snapshot.queries().iter().enumerate().filter_map(|(position, query)| {
        let plan = check_query_plan(query, plans)?;
        PlanReading::application(position, query, plan.portable())
    });
    let policy = crate::native_spec(access.resolved()).catalog();
    filter_groups::select(
        reading,
        snapshot.workload.as_ref(),
        access.profile(),
        &IndexCatalogRows::from_snapshot(snapshot),
        |schema, table| policy.permits_table_index_advice(snapshot, schema, table),
    )
    .groups
}

/// Whether the plan of the statement at `position` measures every filter it runs without an index. A plan another
/// engine owns can't be read by this one's rules, so it establishes nothing here.
pub(crate) fn filtered_scans_are_measured(
    snapshot: &Snapshot,
    position: usize,
    access: culprit_model::engine_access::EngineAccess,
) -> bool {
    use culprit_checks::indexes::filter_groups::PlanReading;
    let engine = access.resolved();
    let Some(query) = snapshot.queries().get(position) else { return false };
    let Some(plan) = &query.plan else { return false };
    let Ok(input) = culprit_plans::insights::PlanInput::for_policy(plan.portable(), engine.plan_policy()) else {
        return false;
    };
    let policy = crate::native_spec(engine).catalog();
    PlanReading::application(position, query, input).is_none_or(|reading| {
        reading.scans_are_measured(
            snapshot.workload.as_ref(),
            access.profile(),
            &IndexCatalogRows::from_snapshot(snapshot),
            |schema, table| policy.permits_table_index_advice(snapshot, schema, table),
        )
    })
}

/// Borrow the catalog separately from the workload whose plans are updated.
pub fn mark_measured_kept(snapshot: &mut Snapshot, engine: culprit_model::engine_access::EngineAccess) {
    let Some(workload) = snapshot.workload.as_mut() else { return };
    let catalog = IndexCatalogRows {
        engine: &snapshot.server.engine,
        database: &snapshot.server.database,
        tables: &snapshot.tables,
        indexes: &snapshot.indexes,
    };
    portable::mark_measured_kept_plans(&mut workload.queries, &catalog, engine.profile());
}

#[cfg(test)]
pub(crate) fn disabled_leading_index<'a>(
    snapshot: &'a Snapshot,
    group: &ScanGroup<'_>,
) -> Option<(usize, &'a IndexStat)> {
    let position = portable::disabled_leading_index(&IndexCatalogRows::from_snapshot(snapshot), group)?;
    Some((position, &snapshot.indexes[position]))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind_filtered(context.source, context.scans()?))
}

pub(crate) fn bind_filtered<'a>(
    source: crate::ResolvedSnapshot<'a>,
    scans: &'a culprit_checks::indexes::filter_groups::PreparedScans<'a>,
) -> portable::FilteredCheck<'a, impl portable::Measurements> {
    portable::FilteredCheck::bind(scans, source.policies(), PreparedFilter { source })
}

struct PreparedFilter<'a> {
    source: crate::ResolvedSnapshot<'a>,
}

impl portable::Measurements for PreparedFilter<'_> {
    fn omit_large(&self, schema: &str, table: &str, include: &mut Vec<String>) -> Option<culprit_model::i18n::Message> {
        large_includes_in(
            self.source.wire(),
            self.source.policies(),
            &self.source.access().id(),
            schema,
            table,
            include,
        )
    }

    fn restore(&self, position: usize, include: &[String]) -> Fix {
        self.source.wire().indexes.get(position).map_or_else(
            || Fix { summary: t!("view.plan_advice.index.definitions_unavailable"), sql: None, cost: None },
            |index| widen_fix_in(self.source, index, include),
        )
    }
}
