//! Qualify index counter deltas and statement links for the SQL Server owner.

use culprit_model::{
    engine_access::EngineAccess,
    finding::{Category, CheckInfo},
    t,
};

use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::check_queries_touching;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::{Contributed, Scan};
use culprit_mssql::catalog::index_operations::contention::history::IndexPopulation;
use culprit_mssql::hot_rows::{ContentionRead, HotRowsDiagnosis};

const ID: &str = "hot-rows";

pub fn hot_rows_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.hot_rows.info.title"),
        category: Category::Indexes,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.hot_rows.info.description"),
    })
}

check!(
    HotRowsCheck: hot_rows_info,
    kit = run,
    evidence = &[Evidence::Source(crate::source_id::INDEX_CONTENTION)],
);

fn contention(
    snapshot: &Snapshot,
    counters: &IndexPopulation<'_>,
    access: EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> ContentionRead {
    ContentionRead::observe(
        counters,
        snapshot.contention_before.as_ref(),
        snapshot.options.as_ref().map(|o| o.window_in_minutes()),
        |schema, table| {
            check_queries_touching(snapshot, schema, table, access.grammar(), Some(plans))
                .map(|row| (row.query.id.as_str(), row.query.observed_wait_ms(culprit_model::waits::WaitClass::Lock)))
        },
    )
}

pub(crate) fn bind(
    source: crate::ResolvedSnapshot<'_>,
    base: &culprit_model::SnapshotBase,
    counters: &IndexPopulation<'_>,
) -> HotRowsDiagnosis {
    HotRowsDiagnosis::bind(Contributed::new(
        crate::analysis::portable::scan_origin(source, base),
        contention(source.wire(), counters, source.access(), source.plans()),
    ))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let counters = source.wire().index_counters();
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base(), &counters))
}

#[cfg(test)]
fn contended_snapshot() -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.indexes.iter_mut().for_each(|i| i.contention = None);
    let index = &mut snapshot.indexes[0];
    index.contention = Some(culprit_mssql::catalog::index_operations::contention::IndexContention {
        row_lock_waits: 3.0,
        row_lock_wait_ms: 20_000.0,
        ..Default::default()
    });
    let qualified = format!("{}.{}", index.schema, index.table);
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut query = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    query.text = format!("SELECT * FROM {qualified}");
    query.waits = vec![crate::WaitStat {
        mechanism: None,
        category: "Lock".into(),
        wait_ms: Some(10_000.0),
        tasks: Some(1.0),
        wait_type: None,
    }];
    *queries = vec![query];
    snapshot
}

#[cfg(test)]
#[test]
fn hot_rows_do_not_name_monitored_catalog_reads() {
    let mut snapshot = contended_snapshot();
    let index = &mut snapshot.indexes[0];
    index.schema = "sys".into();
    index.table = "objects".into();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * FROM sys.objects WHERE object_id = 42".into();
    query.plan = None;
    let findings = crate::analysis::checks::test_kit_run(&HotRowsCheck, &snapshot);
    assert_eq!(findings.len(), 1, "The counters still establish contention");
    assert!(findings[0].queries.is_empty(), "A catalog read is not application work");
}

#[cfg(test)]
#[test]
fn refused_plan_table_links_match_missing_plan() {
    let mut snapshot = contended_snapshot();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    let plan = query.plan.as_mut().unwrap();
    *plan = crate::analysis::plan_fixture::for_owner(plan, culprit_portable_roster::engine_ids::POSTGRES);
    crate::analysis::plan_fixture::edit(plan, |plan| {
        plan.root.object = Some("shop.unrelated".into());
        plan.root.children.clear();
    });
    let id = query.id.clone();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let access = EngineAccess::admitted(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap());
    let plans = crate::CheckEngines::Admitted(&roster).plans();
    let foreign = contention(&snapshot, &snapshot.index_counters(), access, plans);
    snapshot.workload.as_mut().unwrap().queries[0].plan = None;
    let absent = contention(&snapshot, &snapshot.index_counters(), access, plans);
    assert_eq!(
        foreign.statements.iter().map(|row| &row.id).collect::<Vec<_>>(),
        absent.statements.iter().map(|row| &row.id).collect::<Vec<_>>()
    );
    let findings = crate::analysis::checks::test_kit_run(&HotRowsCheck, &snapshot);
    assert_eq!(findings[0].queries[0].id, id);
}
