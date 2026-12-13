//! Qualify index counter deltas and statement links for the SQL Server owner.

use culprit_model::{
    engine_access::EngineAccess,
    finding::{Category, CheckInfo},
    t,
};

use crate::analysis::checks::signals::lock_ms;
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::check_queries_touching;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::{Contributed, Scan};
use culprit_mssql::hot_rows::{ContentionRead, HotRowsDiagnosis, IndexWaits, LockedStatement};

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
    access: EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> ContentionRead {
    let earlier = snapshot.contention_before.as_ref();
    let counters = snapshot.index_counters();
    let mut tables = std::collections::BTreeSet::new();
    let indexes = snapshot
        .indexes
        .iter()
        .filter_map(|index| {
            let c = index.contention.as_ref()?;
            tables.insert((index.schema.as_str(), index.table.as_str()));
            Some(IndexWaits {
                schema: index.schema.clone(),
                table: index.table.clone(),
                name: index.name.clone(),
                waits: c.lock_waits(),
                wait_ms: c.lock_wait_ms(),
                escalations: c.lock_escalations,
                delta: earlier
                    .and_then(|before| before.since(&counters, &index.base))
                    .map(|delta| (delta.waits, delta.wait_ms)),
            })
        })
        .collect();
    let statements = tables
        .into_iter()
        .flat_map(|(schema, table)| {
            check_queries_touching(snapshot, schema, table, access.grammar(), Some(plans)).map(move |row| {
                let query = row.query;
                LockedStatement {
                    schema: schema.to_owned(),
                    table: table.to_owned(),
                    id: query.id.clone(),
                    wait_ms: lock_ms(query),
                }
            })
        })
        .collect();
    ContentionRead {
        taken_at: snapshot.taken_at.clone(),
        earlier: earlier.map(|before| before.taken_at.clone()),
        minutes: snapshot.options.as_ref().map(|options| options.window_in_minutes()),
        indexes,
        statements,
    }
}

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> HotRowsDiagnosis {
    let access = EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    HotRowsDiagnosis::bind(Contributed::new(
        crate::analysis::portable::scan_origin(source, base),
        contention(source.wire(), access, plans),
    ))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
#[test]
fn refused_plan_table_links_match_missing_plan() {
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
    let plan = query.plan.as_mut().unwrap();
    *plan = crate::analysis::plan_fixture::for_owner(plan, culprit_portable_roster::engine_ids::POSTGRES);
    crate::analysis::plan_fixture::edit(plan, |plan| {
        plan.root.object = Some("shop.unrelated".into());
        plan.root.children.clear();
    });
    let id = query.id.clone();
    *queries = vec![query];
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let access = EngineAccess::admitted(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap());
    let plans = crate::CheckEngines::Admitted(&roster).plans();
    let foreign = contention(&snapshot, access, plans);
    snapshot.workload.as_mut().unwrap().queries[0].plan = None;
    let absent = contention(&snapshot, access, plans);
    assert_eq!(
        foreign.statements.iter().map(|row| &row.id).collect::<Vec<_>>(),
        absent.statements.iter().map(|row| &row.id).collect::<Vec<_>>()
    );
    let findings = crate::analysis::checks::test_kit_run(&HotRowsCheck, &snapshot);
    assert_eq!(findings[0].queries[0].id, id);
}
