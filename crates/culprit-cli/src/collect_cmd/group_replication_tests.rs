use super::*;
use clap::Parser;
use culprit_core::telemetry::*;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::CollectionSubject;
#[test]
fn group_replication_collection_requires_explicit_native_instance_and_keeps_bounded_point_selection() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("resource.json");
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
        CollectionSelection::plain_snapshot(super::tests::mysql_dataset("group-replication"))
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
}
