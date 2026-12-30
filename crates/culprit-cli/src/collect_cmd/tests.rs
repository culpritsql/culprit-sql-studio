use culprit_core::telemetry::NativeDataset;
use culprit_mssql::dataset::MssqlDataset;
use culprit_protocol::CollectionBudget;

pub(super) fn mysql_dataset(name: &str) -> culprit_core::telemetry::SnapshotDataset {
    serde_json::from_value(serde_json::json!({"mysql":name})).expect("a native MySQL dataset")
}

#[test]
fn an_explicit_selection_file_never_falls_back_to_default_history_or_echoes_its_contents() {
    use clap::Parser;
    use culprit_core::telemetry::CollectionSelection;
    let directory = std::env::temp_dir().join(format!("culprit-native-selection-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("selection.json");
    std::fs::write(&path, serde_json::to_vec(&CollectionSelection::plain_activity()).unwrap()).unwrap();
    let base = ["culprit", "collect", "once", "fixture", "--output", "capture", "--selection", path.to_str().unwrap()];
    let cli = crate::Cli::try_parse_from(base).unwrap();
    let crate::Command::Collect(super::CollectCommand::Once(args)) = cli.command else { panic!() };
    assert!(matches!(
        args.request(test_recipes()).unwrap().selection,
        CollectionSelection::Activity { focus: None, .. }
    ));
    assert!(crate::Cli::try_parse_from(base.into_iter().chain(["--collection", "activity"])).is_err());
    assert!(
        crate::Cli::try_parse_from(base.into_iter().chain([
            "--from",
            "2020-01-01T00:00:00Z",
            "--until",
            "2020-01-01T01:00:00Z",
        ]))
        .is_err()
    );
    for invalid in [vec![b'x'; 1024 * 1024 + 1], b"{\"secret-selection-canary\":\"never-echo-this\"}".to_vec()] {
        std::fs::write(&path, invalid).unwrap();
        let error = args.request(test_recipes()).unwrap_err();
        assert!(!error.to_string().contains("secret-selection-canary"));
        assert!(!error.to_string().contains("never-echo-this"));
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn resource_discovery_and_capture_require_explicit_bounded_native_identity() {
    use clap::Parser;
    use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::CollectionSubject;
    assert!(crate::Cli::try_parse_from(["culprit", "collect", "resources", "fixture"]).is_err());
    let cli = crate::Cli::try_parse_from(["culprit", "collect", "resources", "fixture", "--kind", "pool"]).unwrap();
    let crate::Command::Collect(super::CollectCommand::Resources(args)) = cli.command else { panic!() };
    assert!(matches!(args.kind, culprit_model::identity::SharedResourceKind::Pool));
    assert_eq!(super::requested_subject(None).unwrap(), CollectionSubject::Database);
    let directory = std::env::temp_dir().join(format!("culprit-resource-identity-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("resource.json");
    let identity = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Pool,
        namespace: NativeIdentity::new("fixture-server"),
        native: NativeIdentity::new("fixture-pool"),
    };
    std::fs::write(&path, serde_json::to_vec(&identity).unwrap()).unwrap();
    assert_eq!(super::requested_subject(Some(&path)).unwrap(), CollectionSubject::Shared { resource: identity });
    let args = [
        "culprit",
        "collect",
        "once",
        "fixture",
        "--collection",
        "resource-history",
        "--from",
        "2020-01-01T00:00:00Z",
        "--until",
        "2020-01-01T00:01:00Z",
        "--output",
        "capture",
        "--resource",
    ];
    let cli = crate::Cli::try_parse_from(args.into_iter().chain([path.to_str().unwrap()])).unwrap();
    let crate::Command::Collect(super::CollectCommand::Once(args)) = cli.command else { panic!() };
    assert!(matches!(args.request(test_recipes()).unwrap().subject, CollectionSubject::Shared { .. }));
    for invalid in [vec![b'x'; 64 * 1024 + 1], b"{\"secret-canary\":\"must-not-appear-in-errors\"}".to_vec()] {
        std::fs::write(&path, invalid).unwrap();
        let error = super::requested_subject(Some(&path)).unwrap_err();
        assert!(!error.to_string().contains("secret-canary"));
        assert!(!error.to_string().contains("must-not-appear"));
    }
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn point_collections_choose_their_dataset_and_reject_historical_windows() {
    use clap::Parser;
    use culprit_core::telemetry::{SnapshotDataset, TelemetryCollection};
    for (name, dataset) in [
        ("statement-counters", SnapshotDataset::StatementCounters),
        ("runtime-distributions", mysql_dataset("runtime-distributions")),
        ("statement-definitions", SnapshotDataset::StatementDefinitions),
        ("sequences", SnapshotDataset::Sequences),
        ("cleanup", SnapshotDataset::Cleanup),
        ("cdc", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc))),
        ("change-feed", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed))),
        ("operational", SnapshotDataset::Operational),
        ("wait-counters", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))),
        ("replication", SnapshotDataset::Replication),
        ("settings", SnapshotDataset::Settings),
        ("resource-pool-settings", SnapshotDataset::Settings),
        ("plan-cache-summary", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PlanCacheSummary))),
        ("tuning", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Tuning))),
        ("statement-grants", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants))),
        ("current-request-memory", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory))),
        ("session-memory", mysql_dataset("session-memory")),
        ("page-wait-targets", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets))),
        ("task-space", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace))),
        ("memory-failures", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures))),
        ("native-failures", SnapshotDataset::NativeFailures),
        ("index-operations", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::IndexOperations))),
        ("tables", SnapshotDataset::Tables),
        ("foreign-keys", SnapshotDataset::ForeignKeys),
        ("columns", SnapshotDataset::Columns),
        ("statistics", SnapshotDataset::Statistics),
        ("indexes", SnapshotDataset::Indexes),
        ("check-constraints", SnapshotDataset::CheckConstraints),
        ("missing-indexes", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MissingIndexes))),
        ("query-compilation", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation))),
        ("cached-runtime", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))),
        ("objects", SnapshotDataset::Objects),
        ("triggers", SnapshotDataset::Triggers),
        ("partitions", SnapshotDataset::Partitions),
        ("cached-definitions", SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))),
        ("retained-plans", SnapshotDataset::RetainedPlans),
    ] {
        let base = ["culprit", "collect", "once", "pilot", "--collection", name, "--output", "capture"];
        let cli = crate::Cli::try_parse_from(base).unwrap();
        let crate::Command::Collect(super::CollectCommand::Once(args)) = cli.command else { panic!("once") };
        assert_eq!(args.request(test_recipes()).unwrap().collection(), TelemetryCollection::Snapshot(dataset));
        if name == "resource-pool-settings" {
            assert_eq!(
                args.request(test_recipes()).unwrap().selection,
                culprit_mssql::selections::resource_pool_settings_selection()
            );
        }
        let cli = crate::Cli::try_parse_from(base.into_iter().chain([
            "--from",
            "2020-01-01T00:00:00Z",
            "--until",
            "2020-01-01T01:00:00Z",
        ]))
        .unwrap();
        let crate::Command::Collect(super::CollectCommand::Once(args)) = cli.command else { panic!("once") };
        assert!(args.request(test_recipes()).is_err());
    }
}
#[test]
fn a_poll_and_a_catalog_read_share_a_chosen_limit_and_have_their_own_without_one() {
    use clap::Parser;
    for (chosen, sessions, tables) in [(None, 1_000, 500), (Some("300"), 300, 300), (Some("5000"), 5_000, 5_000)] {
        for (name, rows) in [("activity", sessions), ("tables", tables)] {
            let base = ["culprit", "collect", "once", "pilot", "--collection", name, "--output", "capture"];
            let limit = chosen.into_iter().flat_map(|rows| ["--max-snapshot-rows", rows]);
            let cli = crate::Cli::try_parse_from(base.into_iter().chain(limit)).unwrap();
            let crate::Command::Collect(super::CollectCommand::Once(args)) = cli.command else { panic!("once") };
            let budget = args.request(test_recipes()).unwrap().budget;
            assert_eq!(budget.max_snapshot_rows, rows, "{name} {chosen:?}");
        }
    }
}
#[test]
fn unattended_identity_configuration_applies_to_both_collection_entry_points() {
    use clap::Parser;
    for arguments in [
        vec!["once", "pilot", "--collection", "activity", "--output", "capture"],
        vec!["activity", "pilot", "--outbox", "outbox"],
    ] {
        let parsed = crate::Cli::try_parse_from(
            ["culprit", "collect"].into_iter().chain(arguments).chain(["--azure-identity", "identity.json"]),
        )
        .unwrap();
        let identity = match parsed.command {
            crate::Command::Collect(super::CollectCommand::Once(args)) => args.identity,
            crate::Command::Collect(super::CollectCommand::Activity(args)) => args.identity,
            _ => panic!("collection entry point"),
        };
        assert_eq!(identity.azure_identity.as_deref(), Some(std::path::Path::new("identity.json")));
    }
}
use super::*;
use clap::Parser;

#[test]
fn resource_history_uses_the_shared_collector_with_its_own_stream_set() {
    let cli = crate::Cli::try_parse_from([
        "culprit",
        "collect",
        "once",
        "pilot",
        "--collection",
        "resource-history",
        "--from",
        "2020-01-01T06:00:00Z",
        "--until",
        "2020-01-01T06:01:00Z",
        "--outbox",
        "outbox",
    ])
    .unwrap();
    let crate::Command::Collect(CollectCommand::Once(args)) = cli.command else { panic!("wrong command") };
    assert_eq!(
        args.request(test_recipes()).unwrap().collection(),
        culprit_core::telemetry::TelemetryCollection::ResourceHistory
    );
    assert_eq!(
        args.request(test_recipes()).unwrap().collection().streams(),
        &[culprit_protocol::TelemetryStream::ResourceSamples]
    );
}

#[test]
fn collection_requires_an_explicit_interval_and_destination() {
    assert!(crate::Cli::try_parse_from(["culprit", "collect", "once", "pilot"]).is_err());
    let cli = crate::Cli::try_parse_from([
        "culprit",
        "collect",
        "once",
        "pilot",
        "--from",
        "2020-01-01T06:00:00Z",
        "--until",
        "2020-01-01T07:00:00Z",
        "--output",
        "observation",
    ])
    .unwrap();
    let crate::Command::Collect(CollectCommand::Once(args)) = cli.command else { panic!("wrong command") };
    assert!(args.request(test_recipes()).unwrap().validate().is_ok());
    assert_eq!(args.request(test_recipes()).unwrap().budget, CollectionBudget::default());
}

#[test]
fn safety_acknowledgement_requires_an_explicit_quiescence_assertion() {
    let arguments = ["culprit", "collect", "admission", "acknowledge", "0123456789abcdef0123456789abcdef"];
    assert!(crate::Cli::try_parse_from(arguments).is_err());
    assert!(crate::Cli::try_parse_from(arguments.into_iter().chain(["--source-quiescent"])).is_ok());
    assert!(crate::Cli::try_parse_from(["culprit", "collect", "admission", "status", "--json"]).is_ok());
    // The queue follows the workspace's record, so it has no acknowledgement of its own.
    let queue = ["culprit", "collect", "outbox", "acknowledge", "journal", "capture", "--source-quiescent"];
    assert!(crate::Cli::try_parse_from(queue).is_err());
}

#[test]
fn a_new_database_is_accepted_for_one_connection_of_one_collector() {
    let arguments = ["culprit", "collect", "admission", "accept-database", "shop"];
    assert!(crate::Cli::try_parse_from(arguments).is_err(), "it needs the collector's state directory");
    assert!(crate::Cli::try_parse_from(arguments.into_iter().chain(["--state", "state dir"])).is_ok());
}

#[test]
fn a_capture_chooses_exactly_one_directory_or_outbox() {
    let base =
        ["culprit", "collect", "once", "pilot", "--from", "2020-01-01T06:00:00Z", "--until", "2020-01-01T07:00:00Z"];
    assert!(crate::Cli::try_parse_from(base).is_err());
    assert!(crate::Cli::try_parse_from(base.into_iter().chain(["--outbox", "journal"])).is_ok());
    assert!(crate::Cli::try_parse_from(base.into_iter().chain(["--outbox", "journal", "--output", "export"])).is_err());
}
#[test]
fn activity_is_an_instantaneous_read_and_rejects_historical_windows() {
    let base = ["culprit", "collect", "once", "pilot", "--collection", "activity", "--outbox", "journal"];
    let cli = crate::Cli::try_parse_from(base).unwrap();
    let crate::Command::Collect(CollectCommand::Once(args)) = cli.command else { panic!("wrong command") };
    assert_eq!(
        args.request(test_recipes()).unwrap().collection(),
        culprit_core::telemetry::TelemetryCollection::Activity
    );
    assert!(crate::Cli::try_parse_from(base.into_iter().chain(["--blocked-seconds", "30"])).is_err());
    let cli = crate::Cli::try_parse_from(base.into_iter().chain([
        "--from",
        "2020-01-01T00:00:00Z",
        "--until",
        "2020-01-02T00:00:00Z",
    ]))
    .unwrap();
    let crate::Command::Collect(CollectCommand::Once(args)) = cli.command else { panic!("wrong command") };
    assert!(args.request(test_recipes()).is_err());
    assert!(crate::Cli::try_parse_from(["culprit", "collect", "once", "pilot", "--outbox", "journal"]).is_err());
}
