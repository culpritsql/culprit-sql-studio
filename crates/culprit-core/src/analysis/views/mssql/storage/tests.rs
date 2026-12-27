use crate::SnapshotDraft as Snapshot;
use culprit_mssql::{
    resources::space::{
        read::StoragePoint,
        report::{StorageReport, explain},
    },
    test_support::storage::read,
};

fn explain_snapshot(snapshot: &Snapshot) -> culprit_model::Result<Option<StorageReport>> {
    culprit_mssql::facts::scan::storage_read(snapshot).map(explain).transpose()
}

#[test]
fn saved_and_shared_storage_say_the_same_as_the_scan() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let mut read = read();
    let StoragePoint::DatabaseFile(file) = &mut read.observations[1].body else { panic!() };
    file.file_guid = Some("private-native-file-guid-canary".into());
    culprit_mssql::facts::scan::set_storage_read(&mut snapshot, Some(Box::new(read))).unwrap();
    let original = explain_snapshot(&snapshot).unwrap().unwrap();
    let restored: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    for copy in [restored, crate::test_support::shared(&snapshot)] {
        let replay = explain_snapshot(&copy).unwrap().unwrap();
        assert_eq!(serde_json::to_value(&original).unwrap(), serde_json::to_value(replay).unwrap());
    }
}
