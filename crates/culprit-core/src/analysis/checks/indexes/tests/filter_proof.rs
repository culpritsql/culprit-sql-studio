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
