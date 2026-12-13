//! Qualify write targets, application statements, and native unused-index proof for the portable log check.

use super::{
    Category, CheckInfo, EngineAccess, Finding, QueryStat, first_verb, is_write, main_statement, names_table, t,
};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::log_volume::{LogTarget, LogVolumeDiagnosis, LogWriteInput};
use culprit_model::{CheckId, SnapshotBase};

const ID: &str = "log-volume";

pub fn log_volume_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.log_volume.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.large_rows_or_log_or_planning),
        requires: vec![],
        description: t!("check.log_volume.info.description"),
    }
}

check!(LogVolumeCheck: log_volume_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::LogBytes)]);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> LogVolumeDiagnosis {
    let access = EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let snapshot = source.wire();
    let writes = crate::analysis::portable::application_query_positions(source)
        .into_iter()
        .filter_map(|position| {
            let query = &snapshot.queries()[position];
            if !is_write(query) {
                return None;
            }
            let insert = first_verb(main_statement(&query.text)).is_some_and(|(_, verb)| verb == "insert");
            let target = log_target(snapshot, access, plans, query);
            Some((position, LogWriteInput { insert, target }))
        })
        .collect();
    LogVolumeDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), writes),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

fn log_target(
    snapshot: &Snapshot,
    access: EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
    query: &QueryStat,
) -> Option<LogTarget> {
    let workload = snapshot.workload.as_ref()?;
    let position = workload.queries.iter().position(|row| std::ptr::eq(row, query))?;
    let plan_view = workload.queries.get(position)?.plan.as_ref().and_then(|plan| plans.plan_view(plan).ok().flatten());
    let objects =
        crate::analysis::support::write_targets_with(query, plan_view.map(|view| view.wire()), || access.grammar());
    let table_position = objects
        .into_iter()
        .find_map(|object| snapshot.tables.iter().position(|table| names_table(&object, &table.schema, &table.name)))?;
    let table = &snapshot.tables[table_position];
    let has_unused_index = snapshot
        .indexes_on(&table.schema, &table.name)
        .any(|index| crate::analysis::indexes::is_unused_in(snapshot, index, access.profile()));
    Some(LogTarget { table_position, has_unused_index })
}
