use crate::analysis::indexes::catalog;
use crate::{QueryStat, SnapshotDraft as Snapshot};
use culprit_check_kit::index_remedy::IndexShape;

fn uses_filtered_index(source: crate::ResolvedSnapshot<'_>, query: &QueryStat) -> bool {
    let snapshot = source.wire();
    let index = &snapshot.indexes[0];
    let shape = IndexShape {
        schema: &index.schema,
        table: &index.table,
        equality: &index.columns,
        inequality: &[],
        include: &[],
    };
    let choice =
        catalog::fix(snapshot, shape, snapshot.workload.as_ref(), &[query], source.access(), source.policies());
    choice.widens.as_deref() == Some(index.name.as_str())
}

fn check_original_and_retained(fixture: &str, cases: &[(&str, bool)]) {
    let mut snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
    let mut index = snapshot
        .indexes
        .iter()
        .find(|index| index.table == "orders" && !index.is_primary_key)
        .expect("an ordinary orders index")
        .clone();
    index.columns = vec!["status".into()];
    index.filter = Some("archived = 0".into());
    index.filter_facts = None;
    index.is_disabled = false;
    snapshot.indexes = vec![index];
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    assert!(queries.len() >= cases.len());
    for (query, (sql, _)) in queries.iter_mut().zip(cases) {
        query.text = (*sql).into();
    }

    crate::redact::stamp_snapshot_for_test(&mut snapshot);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = crate::redact::redact_snapshot_in(&admitted).unwrap();
    let disclosed = crate::ResolvedSnapshot::resolve(&shared, &roster).unwrap();
    let facts = shared.indexes[0].filter_facts.as_ref().expect("retain the decision before hiding values");

    for (position, &(sql, expected)) in cases.iter().enumerate() {
        let query = &snapshot.queries()[position];
        assert_eq!(uses_filtered_index(admitted, query), expected, "original {sql}");
        assert_eq!(facts.matching_queries.contains(&query.id), expected, "captured {sql}");
        let mut hidden = shared.queries()[position].clone();
        assert_eq!(uses_filtered_index(disclosed, &hidden), expected, "shared {sql}");
        // A later display value cannot add a positive match or erase a recorded one.
        hidden.text = format!("SELECT * FROM orders WHERE archived = {}", u8::from(expected));
        assert_eq!(uses_filtered_index(disclosed, &hidden), expected, "retained {sql}");
    }
}

#[test]
fn postgres_dollar_text_supplies_neither_aliases_nor_filter_conditions() {
    check_original_and_retained(
        include_str!("../../../../../../../fixtures/postgres-demo.json"),
        &[
            ("SELECT * FROM orders o WHERE o.archived = 0", true),
            ("SELECT $$ FROM orders AS i $$ FROM invoices i JOIN orders o ON i.id = o.id WHERE i.archived = 0", false),
            ("SELECT $$ o.archived = 0 $$ FROM orders o", false),
            ("SELECT $x$ o.archived = 0 $x$ FROM orders o WHERE o.archived = 1", false),
            ("SELECT $$ o.archived = 1 $$ FROM orders o WHERE o.archived = 0", true),
            ("SELECT * FROM orders o WHERE o.archived = $1", false),
            ("SELECT * FROM orders o WHERE o.archived = 0 AND note = $bad$unfinished", false),
        ],
    );
}

#[test]
fn sqlite_quoted_relations_and_aliases_share_the_same_predicate_proof() {
    check_original_and_retained(
        include_str!("../../../../../../../fixtures/sqlite-demo.json"),
        &[
            ("SELECT * FROM `orders` AS o WHERE o.archived = 0", true),
            ("SELECT * FROM orders AS `o` WHERE `o`.archived = 0", true),
            ("SELECT * FROM orders o JOIN invoices i ON i.id = o.id WHERE i.archived = 0", false),
            ("SELECT * FROM orders o WHERE o.archived = ?", false),
            ("SELECT 'o.archived = 0' FROM orders o /* o.archived = 0 */", false),
        ],
    );
}

#[test]
fn filtered_scan_keeps_the_original_statement_node_and_disabled_index_after_filtering() {
    use crate::analysis::indexes::{disabled_leading_index, filtered_scan, scan_groups};

    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let lookup = snapshot.queries().iter().find(|q| q.text.contains("orders WHERE customer_id")).unwrap().clone();
    let mut monitor = snapshot.queries()[0].clone();
    monitor.text = "SELECT * FROM pg_catalog.pg_class".into();
    let expected_id = lookup.id.clone();
    snapshot.workload.as_mut().unwrap().queries = vec![monitor, lookup];

    let mut disabled = snapshot.indexes.iter().find(|i| i.name == "orders_status_idx").unwrap().clone();
    disabled.columns = vec!["customer_id".into()];
    disabled.is_disabled = true;
    disabled.definition = None;
    disabled.name = "orders_customer_hidden".into();
    let mut unrelated = disabled.clone();
    unrelated.schema = "archive".into();
    snapshot.indexes.insert(0, unrelated);
    let expected_index = snapshot.indexes.len();
    snapshot.indexes.push(disabled);

    let groups = scan_groups(&snapshot);
    let group = groups.iter().find(|g| g.table == "orders" && g.keys == ["customer_id"]).unwrap();
    let [matched] = group.queries.as_slice() else { panic!("one admitted lookup") };
    assert_eq!(matched.position, 1);
    assert_eq!(matched.query_id, expected_id);
    let (position, index) = disabled_leading_index(&snapshot, group).unwrap();
    assert_eq!(position, expected_index);
    assert_eq!(index.schema, "public");
    let findings = filtered_scan(&snapshot);
    let finding = findings.iter().find(|f| f.id == "filtered-scan:public.orders(customer_id)").unwrap();
    assert_eq!(finding.queries.len(), 1);
    assert_eq!(finding.queries[0].id, expected_id);
    assert_eq!(finding.queries[0].plan_node, Some(matched.node.id));
    assert!(finding.summary.contains(&index.name));
}

#[test]
fn admitted_plan_policy_alone_selects_the_parent_for_a_filtered_partition_scan() {
    use crate::analysis::indexes::scan_groups;
    use culprit_portable_roster::engine_ids::{POSTGRES, YUGABYTE};

    fn partition(plan: &mut culprit_model::plan::PortablePlan) -> &mut culprit_model::plan::PlanNode {
        let mut node = &mut plan.root;
        while node.names.relation.is_none() {
            node = node.children.first_mut().unwrap();
        }
        node
    }

    let foreign = crate::analysis::waits::snapshot_with(POSTGRES);
    let mut snapshot = crate::analysis::waits::snapshot_with(YUGABYTE);
    let lookup = |snapshot: &Snapshot| {
        snapshot.queries().iter().find(|q| q.text.contains("orders WHERE customer_id")).unwrap().clone()
    };
    let mut query = lookup(&snapshot);
    query.plan = lookup(&foreign).plan;
    crate::analysis::plan_fixture::edit(query.plan.as_mut().unwrap(), |plan| {
        let node = partition(plan);
        let parent = node.names.relation.take().unwrap();
        assert_eq!(parent.relation.as_str(), "orders");
        node.facts_mut().table_kind = Some("timescale-chunk".into());
        node.names.partition_parent = Some(parent);
        node.object = Some("_timescaledb_internal._hyper_34_12_chunk".into());
        node.names.relation = crate::analysis::plan_fixture::relation(node.object.as_deref().unwrap());
    });
    snapshot.workload.as_mut().unwrap().queries = vec![query];
    let groups = scan_groups(&snapshot);
    let [group] = groups.as_slice() else { panic!("one selective lookup") };
    assert_eq!((group.schema.as_str(), group.table.as_str()), ("public", "orders"));

    let roster = culprit_portable_roster::builtin_roster();
    let access = crate::analysis::test_engine_access(&snapshot);
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let check = crate::analysis::all().into_iter().find(|check| check.info_in(engines).id == "filtered-scan").unwrap();
    let findings = check.run_in(&snapshot, access, engines.plans()).unwrap();
    let [finding] = findings.as_slice() else { panic!("one parent recommendation") };
    assert_eq!(finding.id, "filtered-scan:public.orders(customer_id)");

    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    crate::analysis::plan_fixture::edit(query.plan.as_mut().unwrap(), |plan| {
        let node = partition(plan);
        node.names.partition_parent = None;
    });
    assert!(scan_groups(&snapshot).is_empty());
    assert!(check.run_in(&snapshot, access, engines.plans()).unwrap().is_empty());
}

#[test]
fn filtered_scan_selection_uses_the_admitted_plan_owners_monitoring_rules() {
    let source = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let roster = culprit_portable_roster::builtin_roster();
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let mut query = source.queries().iter().find(|q| q.plan.is_some()).unwrap().clone();
    let local = query.plan.clone().unwrap();
    let imported = crate::analysis::plan_fixture::for_owner(&local, culprit_portable_roster::engine_ids::MSSQL);
    for (text, postgres) in
        [("SELECT * FROM sys.objects WHERE object_id = 42", true), ("SELECT * FROM pg_catalog.pg_class", false)]
    {
        query.text = text.into();
        for (plan, expected) in [(&local, postgres), (&imported, !postgres)] {
            query.plan = Some(plan.clone());
            let input = crate::analysis::support::check_query_plan(&query, Some(plans)).unwrap();
            let reading = culprit_checks::indexes::filter_groups::PlanReading::application(0, &query, input.portable());
            assert_eq!(reading.is_some(), expected, "{text}");
        }
    }
}

#[test]
fn single_statement_selection_matches_the_catalog_scan_and_excludes_monitoring() {
    use crate::analysis::indexes::{IndexCatalogRows, scan_groups};
    use crate::analysis::support::check_query_plan;
    use culprit_checks::indexes::filter_groups::PlanReading;

    let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let access = crate::analysis::test_engine_access(&snapshot);
    let roster = culprit_portable_roster::builtin_roster();
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let groups = scan_groups(&snapshot);
    assert!(!groups.is_empty());
    for (position, query) in snapshot.queries().iter().enumerate() {
        let Some(plan) = check_query_plan(query, Some(plans)) else { continue };
        let expected: Vec<_> = groups
            .iter()
            .flat_map(|group| &group.queries)
            .filter(|scan| scan.position == position)
            .map(|scan| scan.node.id)
            .collect();
        let select = |reading: PlanReading<'_, QueryStat>| {
            reading.indexable_nodes(
                snapshot.workload.as_ref(),
                access.profile(),
                &IndexCatalogRows::from_snapshot(&snapshot),
                |schema, table| {
                    crate::native_spec(access.resolved()).catalog().permits_table_index_advice(&snapshot, schema, table)
                },
            )
        };
        let selected = PlanReading::application(position, query, plan.portable()).map(select).unwrap_or_default();
        assert_eq!(selected, expected);
        if !expected.is_empty() {
            let mut monitor = query.clone();
            monitor.text = "SELECT * FROM pg_catalog.pg_class".into();
            let input = check_query_plan(&monitor, Some(plans)).unwrap();
            assert!(PlanReading::application(position, &monitor, input.portable()).is_none());
        }
    }
}

#[test]
fn refreshed_selectivity_replaces_stale_marks_and_removes_them_without_sufficient_measurements() {
    use culprit_model::plan::{MEASURED_KEPT, NodeKind};

    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../fixtures/mysql-demo.json")).unwrap();
    let access = crate::analysis::test_engine_access(&snapshot);
    let query = &mut snapshot.workload.as_mut().unwrap().queries[1];
    query.text = "SELECT id FROM shop.orders WHERE promo_code = ?".into();
    query.executions = 10.0;
    query.logical_reads = Some(5_000_000.0);
    query.rows = Some(500.0);
    query
        .plan
        .as_mut()
        .unwrap()
        .edit_portable(|plan| {
            plan.root.facts_mut().measured_kept_share = Some(0.75);
            plan.root.props.insert(MEASURED_KEPT.into(), "0.75".into());
            Ok(())
        })
        .unwrap();

    crate::analysis::indexes::mark_measured_kept(&mut snapshot, access);
    let plan = snapshot.queries()[1].plan.as_ref().unwrap();
    let marked: Vec<_> = plan
        .nodes()
        .into_iter()
        .filter(|node| node.facts().measured_kept_share.is_some() || node.props.contains_key(MEASURED_KEPT))
        .collect();
    let [scan] = marked.as_slice() else { panic!("only the measured scan can retain selectivity") };
    assert_eq!(scan.kind, NodeKind::Scan);
    assert_eq!(scan.facts().measured_kept_share, Some(0.0001));
    assert_eq!(scan.props[MEASURED_KEPT], "0.0001");

    let query = &mut snapshot.workload.as_mut().unwrap().queries[1];
    query.text.push_str(" LIMIT 1");
    crate::analysis::indexes::mark_measured_kept(&mut snapshot, access);
    let plan = snapshot.queries()[1].plan.as_ref().unwrap();
    assert!(
        plan.nodes()
            .iter()
            .all(|node| node.facts().measured_kept_share.is_none() && !node.props.contains_key(MEASURED_KEPT))
    );
}
