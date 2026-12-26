use super::*;
use crate::{
    operations::{persistent_versions::MssqlPersistentVersionStore, transactions::MssqlCleanupHorizon},
    sources::{OPEN_TRANSACTIONS, PERSISTENT_VERSION_STORE},
};
use culprit_model::cleanup_report::{CleanupMechanism, CleanupReference};

type Fact = MssqlFact<(), (), ()>;

fn horizon() -> Fact {
    Fact::MssqlCleanupHorizon(MssqlCleanupHorizon { oldest_confirmed: None, oldest_unattributed_versioning: None })
}

fn store() -> Fact {
    let store: MssqlPersistentVersionStore = serde_json::from_value(serde_json::json!({
        "available_columns": ["persistent_version_store_size_kb"], "off_row_kibibytes": "8",
        "off_row_cleanup": {}, "aborted_cleanup": {}
    }))
    .unwrap();
    Fact::MssqlPersistentVersionStore(Box::new(store))
}

#[test]
fn each_read_brings_its_own_kind_of_row() {
    let (horizon, store) = (horizon(), store());
    assert_eq!(horizon.cleanup_finding(OPEN_TRANSACTIONS.name), Some(CleanupFinding::NothingHeld));
    assert_eq!(horizon.cleanup_finding(PERSISTENT_VERSION_STORE.name), None);
    assert_eq!(store.cleanup_finding(PERSISTENT_VERSION_STORE.name), Some(CleanupFinding::Holder));
    assert_eq!(store.cleanup_finding(OPEN_TRANSACTIONS.name), None);
    for own in [&horizon, &store] {
        assert!(own.cleanup_finding("a source that an embedder names").is_some());
    }
    assert!(horizon.explains_an_incident() && !store.explains_an_incident());
}

#[test]
fn each_row_speaks_for_itself_and_a_row_about_something_else_is_refused() {
    let row = |own| CleanupRow {
        reference: CleanupReference { source: "read".into(), observation_key: "row".into(), identity: None },
        own,
    };
    let (horizon, store, other) = (horizon(), store(), Fact::ReadableSecondaryRecoveryScope);
    let parts = Fact::explain_cleanup(vec![row(&horizon), row(&store)], &[]).unwrap();
    let mechanisms: Vec<_> = parts.points.iter().map(|point| point.mechanisms.as_slice()).collect();
    assert_eq!(mechanisms, [&[][..], &[CleanupMechanism::PersistentVersionStore]]);
    assert!(parts.retained.entries.is_empty());
    assert_eq!(other.cleanup_finding("read"), None);
    assert!(Fact::explain_cleanup(vec![row(&other)], &[]).is_err());
}
