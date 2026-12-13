//! Bind the histogram owner's typed plan evidence to this admitted acquisition.

use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::{app_queries_in, check_query_plan, query_handle_of};
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_model::engine_access::EngineAccess;
use culprit_model::{
    SnapshotBase,
    finding::{Category, CheckInfo},
    t,
};
use culprit_mysql_knowledge::histograms::{HistogramDiagnosis, HistogramQuery, histogram_steps};

pub fn missing_histogram_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse("missing-histogram").expect("declared check ID"),
        title: t!("check.missing_histogram.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_portable_roster::engine_ids::MYSQL],
        requires: vec![],
        description: t!("check.missing_histogram.info.description"),
    })
}

check!(
    MissingHistogramCheck: missing_histogram_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Histograms)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> HistogramDiagnosis {
    let access = EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let evidence = histogram_queries(source.wire(), base, access, plans);
    HistogramDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, base), evidence),
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

fn histogram_queries(
    snapshot: &Snapshot,
    base: &SnapshotBase,
    access: EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> Vec<HistogramQuery> {
    let queries = snapshot.queries();
    app_queries_in(snapshot, access)
        .filter_map(|query| {
            let plan = check_query_plan(query, Some(plans))?.wire();
            let position = queries.iter().position(|row| std::ptr::eq(row, query))?;
            Some(HistogramQuery {
                id: query.id.clone(),
                position,
                total_time_ms: query.total_time_ms,
                steps: histogram_steps(base, &query.text, plan.portable()),
            })
        })
        .collect()
}

#[cfg(test)]
#[test]
fn refused_plan_neither_supplies_histogram_evidence_nor_takes_a_slot() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    snapshot.histograms = Some(Vec::new());
    let table = snapshot.tables.iter().find(|t| t.rows.unwrap_or_default() >= 1_000.0).unwrap().qualified();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut query = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    query.text = format!("SELECT * FROM {table} WHERE shipped = ?");
    let plan = query.plan.as_mut().unwrap();
    crate::analysis::plan_fixture::edit(plan, |plan| {
        plan.root.object = Some(table);
        plan.root.kind = culprit_model::plan::NodeKind::Seek;
        plan.root.children.clear();
        plan.root.predicate = Some("shipped = 1".into());
        plan.root.facts_mut().estimated_filtered_percent = Some(10.0);
        plan.root.facts_mut().used_key_parts.clear();
    });
    let mut excluded = query.clone();
    excluded.id = "excluded".into();
    excluded.total_time_ms = 100_000.0;
    let foreign = excluded.plan.as_mut().unwrap();
    *foreign = crate::analysis::plan_fixture::for_owner(foreign, culprit_portable_roster::engine_ids::POSTGRES);
    crate::analysis::plan_fixture::edit(foreign, |foreign| {
        foreign.root.predicate = Some("refunded = 1".into());
    });

    let mut filler = query.clone();
    crate::analysis::plan_fixture::edit(filler.plan.as_mut().unwrap(), |plan| plan.root.predicate = None);
    filler.total_time_ms = 50_000.0;
    query.id = "last-admitted".into();
    query.total_time_ms = 10_000.0;
    *queries = vec![excluded];
    queries.extend((0..19).map(|i| {
        let mut filler = filler.clone();
        filler.id = format!("filler-{i}");
        filler
    }));
    queries.push(query);
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let access = EngineAccess::admitted(roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap());
    let paired = snapshot.checked_pair().unwrap();
    let readings = histogram_queries(&snapshot, paired.base(), access, crate::CheckEngines::Admitted(&roster).plans());
    assert_eq!(readings.len(), 20);
    assert!(!readings.iter().any(|reading| reading.id == "excluded"));
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.remove(0);
    let findings = crate::analysis::checks::test_kit_run(&MissingHistogramCheck, &snapshot);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].queries[0].id, "last-admitted");
}
