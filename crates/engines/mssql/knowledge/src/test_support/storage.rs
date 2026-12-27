//! The allocation of a filegroup and one of its files, from one read of a database.
use crate::{
    pressure_checks::allocation::FILE_CAPACITY_SOURCE,
    resources::{
        files::MssqlDatabaseFile,
        space::read::{StoragePoint, StorageRead, StorageSample},
    },
};
use culprit_model::{DatabaseIdentity, StateSourceCoverage};
use culprit_protocol::ObservationReadContext;

pub fn read() -> StorageRead {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../fixtures/storage.native.json"
    )))
    .unwrap();
    let space = serde_json::from_value(fixture["space"].clone()).unwrap();
    let file: MssqlDatabaseFile = serde_json::from_value(fixture["file"].clone()).unwrap();
    StorageRead {
        target: DatabaseIdentity::server(crate::ID, "sample", "fixture.invalid", 1433, None).into(),
        context: ObservationReadContext::Collector {
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
        },
        sources: vec![StateSourceCoverage::collected(FILE_CAPACITY_SOURCE.into(), 2)],
        observations: vec![
            StorageSample {
                source: FILE_CAPACITY_SOURCE.into(),
                key: "filegroup:1".into(),
                body: StoragePoint::OperationalSpace(space),
            },
            StorageSample {
                source: FILE_CAPACITY_SOURCE.into(),
                key: file.key().unwrap(),
                body: StoragePoint::DatabaseFile(Box::new(file)),
            },
        ],
        read_complete: true,
    }
}
