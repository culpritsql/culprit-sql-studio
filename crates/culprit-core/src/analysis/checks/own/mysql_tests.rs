use crate::analysis::checks::test_own_run;
use culprit_check_kit::{Contributions, Scan, statement_handle::admitted_plans};
use culprit_model::CheckEngines;
use culprit_mysql_knowledge::{
    checks::CLUSTER_HEALTH,
    galera::ClusterHealth,
    histograms::{DECLARATION as MISSING_HISTOGRAM, histogram_queries, histogram_steps},
};

#[test]
fn cluster_health_checks_only_observed_unavailability_or_material_flow_control() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    assert!(test_own_run(&CLUSTER_HEALTH, &snapshot).is_empty());
    for (ready, paused, expected) in [(None, 0.0, false), (Some(true), 0.1, true), (Some(false), 0.0, true)] {
        culprit_mysql_knowledge::facts::scan::set_cluster_health(
            &mut snapshot,
            Some(ClusterHealth { ready, flow_control_paused: Some(paused), ..Default::default() }),
        )
        .unwrap();
        let findings = test_own_run(&CLUSTER_HEALTH, &snapshot);
        assert_eq!(!findings.is_empty(), expected);
        if let Some(finding) = findings.first() {
            assert!(finding.metrics.iter().any(|metric| metric.value == paused));
            assert_eq!(finding.facts.signal_slot, Some(culprit_model::finding::DashboardSignalSlot::OperationalHealth));
        }
    }
}

fn observed_relation(schema: Option<&str>, table: &str) -> culprit_model::PlanRelationName {
    culprit_model::PlanRelationName {
        catalog: None,
        schema: schema.map(|name| culprit_model::SqlIdent::new(name).unwrap()),
        relation: culprit_model::SqlIdent::new(table).unwrap(),
    }
}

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
    let alone = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let everyone = culprit_portable_roster::builtin_roster();
    let paired = snapshot.checked_pair().unwrap();
    let supplied = Contributions::default();
    let owner = everyone.require(&snapshot.server.engine).unwrap();
    let scan = Scan::open(paired.base(), owner, &supplied, crate::engines::builtin_analysis_policies()).unwrap();
    for roster in [&alone, &everyone] {
        let plans = CheckEngines::Admitted(roster).plans();
        let readings = histogram_queries(&scan, &admitted_plans(paired.base(), snapshot.queries(), plans).unwrap());
        assert_eq!(readings.len(), 20, "A foreign plan cannot spend a local histogram slot");
        assert!(!readings.iter().any(|reading| reading.id == "excluded"));
        assert_eq!(readings.last().unwrap().id, "last-admitted");
        assert_eq!(readings.last().unwrap().position, 20, "Keep positions in the original workload");
    }
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.remove(0);
    let findings = test_own_run(&MISSING_HISTOGRAM, &snapshot);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].queries[0].id, "last-admitted");
}
