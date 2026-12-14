//! Bind the histogram owner's typed plan evidence to this admitted acquisition.

use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::{check_query_plan, indexed_app_queries};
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
    HistogramDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), evidence))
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
    indexed_app_queries(snapshot, access.profile())
        .filter_map(|(position, query)| {
            let plan = check_query_plan(query, Some(plans))?.wire();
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
fn observed_relation(schema: Option<&str>, table: &str) -> culprit_model::PlanRelationName {
    culprit_model::PlanRelationName {
        catalog: None,
        schema: schema.map(|name| culprit_model::SqlIdent::new(name).unwrap()),
        relation: culprit_model::SqlIdent::new(table).unwrap(),
    }
}

#[cfg(test)]
#[test]
fn histogram_admission_uses_the_typed_relation_and_its_own_access_paths() {
    use culprit_model::plan::NodeKind;
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    let mut plan = snapshot.queries().iter().find_map(|query| query.plan.as_ref()).unwrap().portable().clone();
    let mut owner = snapshot.tables[0].clone();
    owner.schema = "shop".into();
    owner.name = "eu.orders".into();
    owner.rows = Some(10_000.0);
    let mut dotted = owner.clone();
    dotted.schema = "shop.eu".into();
    dotted.name = "orders".into();
    dotted.rows = Some(200.0);
    let mut unrelated = owner.clone();
    unrelated.schema = "archive".into();
    let mut index = snapshot.indexes[0].clone();
    index.schema = unrelated.schema.clone();
    index.table = unrelated.name.clone();
    index.columns = vec!["total".into()];
    snapshot.tables = vec![dotted, unrelated, owner];
    snapshot.indexes = vec![index];
    plan.root.children.clear();
    plan.root.kind = NodeKind::Scan;
    plan.root.predicate = Some("shipped = 1".into());
    plan.root.object = Some("shop.eu.orders".into());
    for _ in 0..2 {
        let captured = snapshot.checked_pair().unwrap();
        let base = captured.base();
        let query = "SELECT * FROM shop.`eu.orders` WHERE shipped = 1 ORDER BY total";
        plan.root.names.relation = Some(observed_relation(Some("shop"), "eu.orders"));
        let steps = histogram_steps(base, query, &plan);
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].schema, "shop");
        assert_eq!(steps[0].table, "eu.orders");
        assert_eq!(steps[0].rows, Some(10_000.0));
        assert!(steps[0].ordering_columns.is_empty(), "a different schema cannot supply an access path");
        let mut foreign = observed_relation(Some("shop"), "eu.orders");
        foreign.catalog = Some(culprit_model::SqlIdent::new("other_database").unwrap());
        for target in [None, Some(foreign), Some(observed_relation(None, "eu.orders"))] {
            plan.root.names.relation = target;
            assert!(histogram_steps(base, query, &plan).is_empty(), "a display name cannot supply a missing owner");
        }
        snapshot.tables.reverse();
    }
}

#[cfg(test)]
#[test]
fn refused_plan_neither_supplies_histogram_evidence_nor_takes_a_slot() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    snapshot.histograms = Some(Vec::new());
    let observed = snapshot.tables.iter().find(|t| t.rows.unwrap_or_default() >= 1_000.0).unwrap();
    let table = observed.qualified();
    let relation = observed_relation(Some(&observed.schema), &observed.name);
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut query = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    query.text = format!("SELECT * FROM {table} WHERE shipped = ?");
    let plan = query.plan.as_mut().unwrap();
    crate::analysis::plan_fixture::edit(plan, |plan| {
        plan.root.object = Some(table);
        plan.root.names.relation = Some(relation);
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
    let all = culprit_portable_roster::builtin_roster();
    let readings = histogram_queries(&snapshot, paired.base(), access, crate::CheckEngines::Admitted(&all).plans());
    assert_eq!(readings.len(), 20, "A foreign plan cannot spend a local histogram slot");
    assert_eq!(readings.last().unwrap().id, "last-admitted");
    assert_eq!(readings.last().unwrap().position, 20, "Keep positions in the original workload");
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.remove(0);
    let findings = crate::analysis::checks::test_kit_run(&MissingHistogramCheck, &snapshot);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].queries[0].id, "last-admitted");
}
