use super::*;
use culprit_model::plan::NativePlanFacts;
use std::collections::BTreeMap;

fn probe(input: &str) -> Probe<'_> {
    Probe::new(input, input, input, input.trim_start(), true).unwrap()
}

#[test]
fn ysql_claims_its_markers_exclusively_and_shares_an_ordinary_explain() {
    let plain = probe(r#"{"Plan":{"Node Type":"Seq Scan"}}"#);
    assert!(matches!((CODEC_YUGABYTE_JSON.detect)(&plain), Ok(Claim::Shared("postgres-explain-json"))));
    let marked = probe(r#"[{"Plan":{"Node Type":"Seq Scan","Storage Table Read Requests":null}}]"#);
    assert!(matches!((CODEC_YUGABYTE_JSON.detect)(&marked), Ok(Claim::Match)));
    assert_eq!(CODEC_YUGABYTE_JSON.codec.is_some(), cfg!(feature = "plan-codecs"));
}

#[test]
fn node_keys_are_canonical_and_duplicate_inputs_cannot_overwrite_measurements() {
    for input in [
        r#"{"nodes":{"01":{"rows_scanned":1}}}"#,
        r#"{"nodes":{"1":{},"1":{"rows_scanned":2}}}"#,
        r#"{"nodes":{"4294967296":{}}}"#,
    ] {
        assert!(serde_json::from_str::<YugabytePlanFacts>(input).is_err(), "{input}");
    }
    let facts: YugabytePlanFacts = serde_json::from_str(r#"{"nodes":{"12":{},"2":{"rows_scanned":0}}}"#).unwrap();
    let wire = serde_json::to_string(&facts).unwrap();
    assert!(wire.find(r#""2""#).unwrap() < wire.find(r#""12""#).unwrap());
    assert_eq!(facts.nodes[&2].rows_scanned, Some(0.0));
}

#[test]
fn rekeying_prunes_missing_nodes_and_is_atomic_on_a_collision() {
    let mut facts = YugabytePlanFacts {
        docdb: None,
        nodes: BTreeMap::from([(1, DocdbMetrics::default()), (2, DocdbMetrics::default())]),
    };
    let original = facts.clone();
    assert!(facts.rekey_nodes(&BTreeMap::from([(1, 3), (2, 3)])).is_err());
    assert_eq!(facts, original);

    facts.rekey_nodes(&BTreeMap::from([(1, 4)])).unwrap();
    assert_eq!(facts.nodes.keys().copied().collect::<Vec<_>>(), vec![4]);
    facts.rekey_nodes(&BTreeMap::new()).unwrap();
    assert!(facts.is_empty());
}

#[cfg(feature = "plan-codecs")]
#[test]
fn storage_counts_keep_their_per_loop_population_and_validate_existing_node_ids() {
    let codec = CODEC_YUGABYTE_JSON.codec.unwrap();
    let marked = r#"[{"Plan":{"Node Type":"Result","Plans":[null,{"Node Type":"Index Scan","Actual Loops":20,
        "Storage Index Rows Scanned":1,"Storage Index Read Requests":0,"Storage Index Filter":"order_id = 1"}]},
        "Storage Read Requests":21}]"#;
    let parsed = codec.parse(&probe(marked), &crate::PLAN_POLICY).unwrap();
    let child = &parsed.plan.root.children[0];
    let native = parsed.native.unwrap();
    assert_eq!(native.docdb.as_ref().unwrap().read_requests, Some(21.0));
    assert_eq!(native.nodes[&child.id].read_requests, Some(0.0));
    assert_eq!(native.nodes[&child.id].rows_scanned, Some(1.0));
    assert_eq!(child.rows_read_total(), Some(20.0));
    native.validate(&parsed.plan).unwrap();
    let mut orphan = native;
    orphan.nodes.insert(99, DocdbMetrics::default());
    assert!(orphan.validate(&parsed.plan).is_err());
}

#[cfg(feature = "plan-codecs")]
#[test]
fn shared_json_neither_invents_docdb_work_nor_inherits_heap_measurements() {
    let json = r#"{"Plan":{"Node Type":"Index Only Scan","Heap Fetches":40,"Shared Hit Blocks":15,"Plan Rows":0}}"#;
    let parsed = CODEC_YUGABYTE_JSON.codec.unwrap().parse(&probe(json), &crate::PLAN_POLICY).unwrap();
    assert_eq!(parsed.plan.engine, crate::ID);
    assert!(parsed.native.is_none());
    assert!(parsed.plan.root.facts.heap_fetches.is_none());
    assert!(parsed.plan.root.runtime.unwrap().logical_reads.is_none());
}
