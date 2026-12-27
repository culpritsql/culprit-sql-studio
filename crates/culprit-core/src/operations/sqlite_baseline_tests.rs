use super::compare;
use crate::SnapshotDraft as Snapshot;
use culprit_model::identity::{BaselinePurpose, DatabaseIdentity, DatabaseLocation};
use culprit_protocol::own_scan::{Place, ScanFacts};
use culprit_sqlite_knowledge::{evidence::SqliteFact, file::SqliteFileHealth};

fn is_health(fact: &SqliteFact) -> bool {
    fact.file_health().is_some()
}

fn file_health(scan: &Snapshot) -> &SqliteFileHealth {
    scan.place(Place::Own(&is_health)).unwrap().and_then(SqliteFact::file_health).unwrap()
}

/// The WAL file had this size.
fn measure_wal(scan: &mut Snapshot, wal_bytes: Option<f64>) {
    let health = SqliteFact::FileHealth(Box::new(SqliteFileHealth { wal_bytes, before: None }));
    scan.fill(Place::Own(&is_health), Some(health)).unwrap();
}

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
    measure_wal(&mut previous, Some(11.0));
    let mut current = previous.clone();
    current.taken_at = "2026-01-01T00:01:00Z".into();
    current.id = "current-wal-scan".into();
    measure_wal(&mut current, Some(33.0));

    compare(&previous, &mut current);
    let prior = file_health(&current).before.as_ref().unwrap();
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
        assert!(file_health(&compared).before.is_none());
        assert!(
            !compared.baseline_references().iter().any(|reference| reference.purpose == BaselinePurpose::Operations)
        );
        ambiguous.observations.reverse();
    }

    measure_wal(&mut previous, None);
    compare(&previous, &mut current);
    assert!(file_health(&current).before.is_none());
    assert!(!current.baseline_references().iter().any(|reference| reference.purpose == BaselinePurpose::Operations));
}
