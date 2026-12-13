use crate::analysis::indexes::catalog;
use crate::{QueryStat, SnapshotDraft as Snapshot};
use culprit_check_kit::index_remedy::IndexShape;
use culprit_model::engine_access::EngineAccess;

fn uses_filtered_index(snapshot: &Snapshot, query: &QueryStat, engine: EngineAccess) -> bool {
    let index = &snapshot.indexes[0];
    let shape = IndexShape {
        schema: &index.schema,
        table: &index.table,
        equality: &index.columns,
        inequality: &[],
        include: &[],
    };
    let choice = catalog::fix(snapshot, shape, &[query], engine);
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
    let engine = EngineAccess::admitted(admitted.engine());
    let shared = crate::redact::redact_snapshot_in(&admitted).unwrap();
    let facts = shared.indexes[0].filter_facts.as_ref().expect("retain the decision before hiding values");

    for (position, &(sql, expected)) in cases.iter().enumerate() {
        let query = &snapshot.queries()[position];
        assert_eq!(uses_filtered_index(&snapshot, query, engine), expected, "original {sql}");
        assert_eq!(facts.matching_queries.contains(&query.id), expected, "captured {sql}");
        let mut hidden = shared.queries()[position].clone();
        assert_eq!(uses_filtered_index(&shared, &hidden, engine), expected, "shared {sql}");
        // A later display value cannot add a positive match or erase a recorded one.
        hidden.text = format!("SELECT * FROM orders WHERE archived = {}", u8::from(expected));
        assert_eq!(uses_filtered_index(&shared, &hidden, engine), expected, "retained {sql}");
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
fn single_statement_selection_matches_the_catalog_scan_and_excludes_monitoring() {
    use crate::analysis::indexes::{indexable_scans_for, scan_groups};
    use crate::analysis::support::check_query_plan;

    let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    let access = crate::analysis::test_engine_access(&snapshot);
    let roster = culprit_portable_roster::builtin_roster();
    let plans = crate::CheckEngines::Admitted(&roster).plans();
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
        assert_eq!(indexable_scans_for(&snapshot, access, position, query, plan), expected);
        if !expected.is_empty() {
            let mut monitor = query.clone();
            monitor.text = "SELECT * FROM pg_catalog.pg_class".into();
            let input = check_query_plan(&monitor, Some(plans)).unwrap();
            assert!(indexable_scans_for(&snapshot, access, position, &monitor, input).is_empty());
        }
    }
}
