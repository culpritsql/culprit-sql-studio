use super::compare;
use crate::SnapshotDraft as Snapshot;
use crate::facts::sqlite::{file_health, set_file_health};
use culprit_model::identity::{BaselinePurpose, DatabaseIdentity, DatabaseLocation};
use culprit_sqlite_knowledge::file::SqliteFileHealth;

#[test]
fn sqlite_baselines_require_one_unambiguous_measured_wal_read() {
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

    let mut ambiguous = previous.clone();
    ambiguous.observations.push(current.observations.last().unwrap().clone());
    for _ in 0..2 {
        let mut compared = current.clone();
        compare(&ambiguous, &mut compared);
        assert!(file_health(&compared).unwrap().before.is_none());
        assert!(
            !compared.baseline_references().iter().any(|reference| reference.purpose == BaselinePurpose::Operations)
        );
        ambiguous.observations.reverse();
    }

    set_file_health(&mut previous, Some(SqliteFileHealth { wal_bytes: None, before: None })).unwrap();
    compare(&previous, &mut current);
    assert!(file_health(&current).unwrap().before.is_none());
    assert!(!current.baseline_references().iter().any(|reference| reference.purpose == BaselinePurpose::Operations));
}
