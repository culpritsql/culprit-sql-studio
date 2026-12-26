//! What the listed engines answer about a scan that Core opened.
use super::evidence_of;
use crate::{SnapshotDraft, analysis::postgres_settings_fixture::record_settings_acquisition, test_support};
use culprit_check_kit::own_gaps::EngineEvidence;
use culprit_model::{EngineId, NativeQueryIdentity, SourceState, catalog::Setting, coverage::sources, message};
use culprit_portable_roster::{builtin_roster, engine_ids};

const POSTGRES: &str = include_str!("../../../../../fixtures/postgres-demo.json");
const YUGABYTE: &str = include_str!("../../../../../fixtures/yugabyte-demo.json");

fn scan(demo: &str) -> SnapshotDraft {
    serde_json::from_str(demo).unwrap()
}

fn of(engine: &EngineId) -> EngineEvidence<SnapshotDraft> {
    evidence_of(test_support::engine(&builtin_roster(), engine))
}

#[test]
fn only_the_engines_with_answers_of_their_own_are_asked() {
    let answering = [engine_ids::POSTGRES, engine_ids::YUGABYTE];
    for engine in builtin_roster().engines() {
        let id = engine.id();
        let evidence = evidence_of(engine);
        assert_eq!(evidence.own.is_some(), answering.contains(&id), "{id:?}");
        assert_eq!(evidence.policy, crate::own_policies(&id).evidence, "{id:?}");
    }
}

/// Without its sharding nobody can judge an index. That says nothing about the indexes of another table.
#[test]
fn an_index_without_sharding_withholds_only_its_own_table() {
    let evidence = of(&engine_ids::YUGABYTE);
    let mut scan = scan(YUGABYTE);
    let why = |scan: &_, name: &str| evidence.index_catalog_problem(scan, &|_, table| table == name);
    let of_table = |scan: &_, name: &str| why(scan, name).is_some();
    assert!(!of_table(&scan, "orders"));
    scan.indexes.iter_mut().find(|index| index.table == "orders").unwrap().native = None;
    assert!(of_table(&scan, "orders") && !of_table(&scan, "customers"));
    assert!(evidence.index_catalog_problem(&scan, &|_, _| true).is_some());
    let storage = scan.sources.iter_mut().find(|read| read.source.as_str() == sources::TABLE_STORAGE).unwrap();
    (storage.state, storage.reason) = (SourceState::Unavailable, Some(message!("evidence.unmeasured").into()));
    assert!(!of_table(&scan, "customers"), "a saved list of indexes says itself which columns are hashed");
    let said = why(&scan, "orders").unwrap();
    assert_eq!(said.message(), message!("evidence.unmeasured"), "the reason of the read that has it otherwise");
}

/// A count belongs to one statement on one node. Without that node nobody knows whose it is.
#[test]
fn retries_are_counted_only_for_a_statement_with_its_node() {
    let evidence = of(&engine_ids::YUGABYTE);
    let mut scan = scan(YUGABYTE);
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    let id = query.id.clone();
    let qualifiers = [("database_oid", "16384"), ("userid", "10"), ("node", "0123456789abcdef0123456789abcdef")];
    query.native_identity = None;
    assert!(!evidence.counts_retries(&scan, &id));
    let native_identity = NativeQueryIdentity {
        query_id: id.clone(),
        qualifiers: qualifiers.map(|(name, value)| (name.into(), value.into())).into(),
    };
    scan.workload.as_mut().unwrap().queries[0].native_identity = Some(native_identity);
    assert!(evidence.counts_retries(&scan, &id));
    assert!(!evidence.counts_retries(&scan, "another statement"));
    assert!(!of(&engine_ids::POSTGRES).counts_retries(&scan, &id));
}

#[test]
fn settings_are_judged_only_with_a_read_that_met_a_primary() {
    let evidence = of(&engine_ids::POSTGRES);
    let mut scan = scan(POSTGRES);
    scan.settings =
        vec![Setting { name: "autovacuum".into(), value: "on".into(), default_value: None, scope: "server".into() }];
    let mut problem = |writable| {
        record_settings_acquisition(&mut scan, writable);
        evidence.settings_problem(&scan)
    };
    assert_eq!(problem(true), None);
    assert!(problem(false).is_some(), "a server in recovery cleans nothing up");
    assert_eq!(problem(true), None);
    scan.identity = None;
    assert!(evidence.settings_problem(&scan).is_some(), "the read may be another database's");
}
