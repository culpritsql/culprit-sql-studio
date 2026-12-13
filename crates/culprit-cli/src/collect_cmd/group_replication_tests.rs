use super::*;
use clap::Parser;
use culprit_core::telemetry::MysqlDataset;
use culprit_core::telemetry::*;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::CollectionSubject;
#[test]
fn group_replication_collection_requires_explicit_native_instance_and_keeps_bounded_point_selection() {
    let directory = std::env::temp_dir().join(format!(
        "culprit-gr-selection-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("resource.json");
    let resource = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-server"),
        native: NativeIdentity::new("original-observer"),
    };
    std::fs::write(&path, serde_json::to_vec(&resource).unwrap()).unwrap();
    let base = ["culprit", "collect", "once", "fixture", "--collection", "group-replication", "--output", "capture"];
    let cli = crate::Cli::try_parse_from(base.into_iter().chain(["--resource", path.to_str().unwrap()])).unwrap();
    let crate::Command::Collect(CollectCommand::Once(args)) = cli.command else { panic!() };
    let request = args.request(test_recipes()).unwrap();
    assert_eq!(request.subject, CollectionSubject::Shared { resource });
    assert_eq!(
        request.selection,
        CollectionSelection::plain_snapshot(SnapshotDataset::Mysql(MysqlDataset::GroupReplication))
    );
    let cli = crate::Cli::try_parse_from(base).unwrap();
    let crate::Command::Collect(CollectCommand::Once(args)) = cli.command else { panic!() };
    assert!(args.request(test_recipes()).is_err());
    let cli = crate::Cli::try_parse_from(base.into_iter().chain([
        "--resource",
        path.to_str().unwrap(),
        "--from",
        "2020-01-01T00:00:00Z",
        "--until",
        "2020-01-01T01:00:00Z",
    ]))
    .unwrap();
    let crate::Command::Collect(CollectCommand::Once(args)) = cli.command else { panic!() };
    assert!(args.request(test_recipes()).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}
