use super::{CachedRuntimeRead, CollectionTarget, read, snapshot};
use crate::facts::MssqlFact;
use culprit_check_kit::own_checks::OwnChecks;

fn known_database() -> (CachedRuntimeRead, crate::SnapshotDraft) {
    let mut read = read();
    let mut database = read.description.target.database().unwrap().clone();
    database.incarnation = Some("original-native-database-guid".into());
    read.description.target = database.clone().into();
    let mut snapshot = snapshot(read.clone());
    snapshot.server.engine = database.engine.clone();
    snapshot.server.database = database.database.clone();
    snapshot.identity = Some(database);
    (read, snapshot)
}

#[test]
fn exact_native_database_namespace_survives_an_endpoint_alias_and_database_rename_without_source_repair() {
    let (read, mut snapshot) = known_database();
    let before = serde_json::to_vec(&read.description).unwrap();
    let current = snapshot.identity.as_mut().unwrap();
    current.database = "native-renamed-database".into();
    current.location = culprit_model::identity::DatabaseLocation::Server {
        host: "new-alias.invalid".into(),
        port: 1444,
        instance: None,
    };
    snapshot.server.database = current.database.clone();
    assert!(snapshot.matches_captured_database(&read.description.target));
    assert_eq!(before, serde_json::to_vec(&read.description).unwrap());
    assert!(
        !snapshot.compare_target_namespace(&read.description.target).allows_comparison(),
        "the narrow native namespace rule does not change general endpoint comparison"
    );
}

#[test]
fn matching_names_and_endpoints_never_fill_an_unknown_or_changed_native_database_incarnation() {
    for change in ["source-unknown", "scan-unknown", "both-unknown", "source-blank", "scan-blank", "changed", "missing"]
    {
        let (mut read, mut snapshot) = known_database();
        let CollectionTarget::Database(original) = &mut read.description.target else { panic!() };
        match change {
            "source-unknown" => original.incarnation = None,
            "scan-unknown" => snapshot.identity.as_mut().unwrap().incarnation = None,
            "both-unknown" => {
                original.incarnation = None;
                snapshot.identity.as_mut().unwrap().incarnation = None;
            }
            "source-blank" => original.incarnation = Some("   ".into()),
            "scan-blank" => snapshot.identity.as_mut().unwrap().incarnation = Some("   ".into()),
            "changed" => snapshot.identity.as_mut().unwrap().incarnation = Some("replacement-native-guid".into()),
            _ => snapshot.identity = None,
        }
        assert!(!snapshot.matches_captured_database(&read.description.target), "{change}");
    }
}

#[test]
fn a_native_identifier_cannot_correct_an_identity_that_names_another_scan_engine_or_database() {
    for change in ["server-engine", "identity-engine", "server-database", "identity-database"] {
        let (read, mut snapshot) = known_database();
        match change {
            "server-engine" => snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES,
            "identity-engine" => {
                snapshot.identity.as_mut().unwrap().engine = culprit_portable_roster::engine_ids::POSTGRES
            }
            "server-database" => snapshot.server.database = "another-database".into(),
            _ => snapshot.identity.as_mut().unwrap().database = "another-database".into(),
        }
        assert!(!snapshot.matches_captured_database(&read.description.target), "{change}");
    }
}

/// The check of repeated spills takes every cached statement that it gets for one of this database.
#[test]
fn a_check_gets_no_statement_that_is_known_to_be_of_another_database() {
    let (read, snapshot) = known_database();
    let fact = MssqlFact::CachedRuntime(Box::new(read));
    assert!(fact.is_about(&snapshot.server, snapshot.identity.as_ref()));
    let mut restored = snapshot.identity.clone().unwrap();
    restored.incarnation = Some("replacement-native-guid".into());
    assert!(!fact.is_about(&snapshot.server, Some(&restored)));
    let mut elsewhere = snapshot.server.clone();
    elsewhere.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(!fact.is_about(&elsewhere, snapshot.identity.as_ref()));
}
