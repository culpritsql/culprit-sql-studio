use super::compare;
use crate::SnapshotDraft as Snapshot;
use crate::facts::sqlite::{file_health, set_file_health};
use culprit_model::identity::{BaselinePurpose, DatabaseIdentity, DatabaseLocation};
use culprit_sqlite_knowledge::file::SqliteFileHealth;

#[test]
fn sqlite_baselines_keep_the_first_wal_read_and_clear_it_when_the_next_input_is_unknown() {
    let at = "2026-01-01T00:00:00Z";
    let mut previous: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    let identity = DatabaseIdentity {
        engine: culprit_portable_roster::engine_ids::SQLITE,
        database: previous.server.database.clone(),
        location: DatabaseLocation::File { path: "/fixture/catalog.sqlite".into() },
        incarnation: None,
    };
    previous.observations.clear();
    previous.bind_identity(identity.clone());
    previous.taken_at = at.into();
    previous.id = "prior-wal-scan".into();
    set_file_health(&mut previous, Some(SqliteFileHealth { wal_bytes: Some(11.0), before: None })).unwrap();
    let mut duplicate = previous.observations.last().unwrap().clone();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Sqlite(
        culprit_sqlite_knowledge::evidence::SqliteFact::FileHealth(health),
    )) = &mut duplicate.body
    else {
        panic!("set_file_health must add a SQLite health observation");
    };
    health.wal_bytes = Some(22.0);
    previous.observations.push(duplicate);

    let mut current = previous.clone();
    current.taken_at = "2026-01-01T00:01:00Z".into();
    current.id = "current-wal-scan".into();
    set_file_health(&mut current, Some(SqliteFileHealth { wal_bytes: Some(33.0), before: None })).unwrap();

    compare(&previous, &mut current);
    let prior = file_health(&current).unwrap().before.as_ref().unwrap();
    assert_eq!((prior.count, prior.at.as_str()), (11.0, at));
    let references = current.baseline_references();
    let reference = references.iter().find(|reference| reference.purpose == BaselinePurpose::Operations).unwrap();
    assert_eq!(reference.scan.id.as_deref(), Some("prior-wal-scan"));
    assert_eq!(reference.scan.database.as_ref(), Some(&identity));

    set_file_health(&mut previous, Some(SqliteFileHealth { wal_bytes: None, before: None })).unwrap();
    compare(&previous, &mut current);
    assert!(file_health(&current).unwrap().before.is_none());
    assert!(!current.baseline_references().iter().any(|reference| reference.purpose == BaselinePurpose::Operations));
}
