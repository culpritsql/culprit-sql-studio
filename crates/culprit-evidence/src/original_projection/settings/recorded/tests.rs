use super::is_one_read;
use culprit_model::{
    DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    coverage::StateSourceCoverage,
};
use culprit_protocol::{CollectionTarget, DatasetFields, NativeReadContext, SourcePartition, StateSnapshotDescription};

const ENGINE: EngineId = EngineId::from_static("test-owner");

fn database(incarnation: Option<&str>) -> DatabaseIdentity {
    let mut database = DatabaseIdentity::server(ENGINE, "orders", "db.example", 1000, None);
    database.incarnation = incarnation.map(str::to_owned);
    database
}

fn server(epoch: Option<&str>) -> SourcePartition {
    let member = SharedResourceIdentity {
        engine: ENGINE,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("instance"),
        native: NativeIdentity::new("primary"),
    };
    SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.map(str::to_owned) }
}

/// Two settings that one read of a known server found.
struct Read {
    header: StateSnapshotDescription<DatasetFields<()>>,
    acquisition: NativeReadContext,
    target: CollectionTarget,
    rows: usize,
}

fn accepts(change: impl FnOnce(&mut Read)) -> bool {
    let acquisition = NativeReadContext {
        target: database(None).into(),
        partition: server(Some("first")),
        observed_from: "2030-05-06T04:00:00Z".into(),
        observed_until: "2030-05-06T04:00:01Z".into(),
        database_writable: Some(false),
    };
    let coverage = StateSourceCoverage::collected("settings".into(), 2);
    let header = StateSnapshotDescription::single_source(DatasetFields::Settings, &acquisition, coverage).unwrap();
    let mut read = Read { header, target: acquisition.target.clone(), acquisition, rows: 2 };
    change(&mut read);
    is_one_read(&read.header, &read.acquisition, &read.target, read.rows).unwrap()
}

#[test]
fn settings_need_a_known_server_or_a_known_database() {
    let from = |partition: SourcePartition, incarnation| {
        accepts(|read| {
            read.acquisition.partition = partition;
            read.acquisition.target = database(incarnation).into();
            read.target = read.acquisition.target.clone();
        })
    };
    assert!(from(server(Some("first")), None));
    // A service that hides its servers.
    assert!(from(SourcePartition::Target, Some("orders since March")));
    assert!(!from(SourcePartition::Target, None));
    // Settings can be compared across a restart. So a copy that hides its start only has to say which one it is.
    assert!(from(server(None), Some("orders since March")));
    assert!(!from(server(None), None), "nobody knows which database has this address now");
}

#[test]
fn settings_come_from_one_complete_read() {
    assert!(accepts(|_| ()));
    assert!(accepts(|read| read.rows = 0), "a part of the rows can be selected");
    assert!(accepts(|read| read.header.observed_from = "2030-05-06T06:00:00+02:00".into()), "the same time");
    assert!(!accepts(|read| read.rows = 3), "more rows than the read had");
    assert!(!accepts(|read| read.header.dataset = DatasetFields::Operational));
    assert!(!accepts(|read| read.header.sources.clear()));
    assert!(!accepts(|read| read.acquisition.database_writable = None));
    assert!(!accepts(|read| read.target = database(Some("another one")).into()));
    assert!(!accepts(|read| read.header.observed_from = "2030-05-06T04:00:00.5Z".into()));
    assert!(!accepts(|read| read.header.observed_until = "2030-05-06T04:00:02Z".into()));
}
