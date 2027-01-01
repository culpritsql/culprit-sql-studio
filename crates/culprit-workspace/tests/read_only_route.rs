//! The way to a read-only replica, from the collector's guide to what SQL Server is told at the login.
use culprit_core::telemetry::{CollectionRequest, CollectionSelection};
use culprit_native_collector::collector::fleet::FleetBackend;
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::{CollectionBudget, CollectionSubject, connection::ConnectionSpec};
use culprit_workspace::{ProviderReadContext, ProviderRegistration, Workspace};
use std::{path::Path, sync::Arc};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[path = "../../../tests/support/tds.rs"]
#[allow(dead_code, reason = "Only the login matters here")]
mod tds;

const GUIDE: &str = include_str!("../../../docs/collector.md");

/// The connections of the guide's example, to a server on this machine. Everything else about them stays as it is there.
fn save_the_example(home: &Path, port: u16) {
    let (_, section) = GUIDE.split_once("### A read-only replica").unwrap();
    let (_, example) = section.split_once("```toml\n").unwrap();
    let (example, _) = example.split_once("```").unwrap();
    let mut file: toml::Table = example.parse().expect("the example is a connections file");
    let connections = file["connections"].as_table_mut().unwrap();
    assert_eq!(connections.keys().collect::<Vec<_>>(), ["shop", "shop-replica"]);
    for (_, connection) in connections.iter_mut() {
        let connection = connection.as_table_mut().unwrap();
        connection.extend([
            ("host".into(), "127.0.0.1".into()),
            ("port".into(), i64::from(port).into()),
            ("auth".into(), "password".into()),
            ("user".into(), "reader".into()),
            ("password_env".into(), "PATH".into()),
        ]);
    }
    std::fs::write(home.join("connections.toml"), toml::to_string(&file).unwrap()).unwrap();
}

/// Whether the login of this connection asks for a replica.
async fn asks_for_a_replica(workspace: &Workspace, connection: &str, listener: &TcpListener, output: &Path) -> bool {
    // Where a login message says what kind of client it is, and the bit that asks for a replica there.
    const KIND: usize = 26;
    const READ_ONLY_INTENT: u8 = 0x20;
    let server = async {
        let (mut client, _) = listener.accept().await.unwrap();
        tds::packet(&mut client, 0x12).await;
        tds::reply(&mut client, &[1, 0, 6, 0, 1, 0xff, 2]).await;
        tds::packet(&mut client, 0x10).await[KIND] & READ_ONLY_INTENT != 0
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    FleetBackend::validate_target(workspace, connection).expect("a collector can use the example unattended");
    let selected = workspace.connections();
    let selected = selected.select(connection).unwrap();
    let stop = CancellationToken::new();
    let poll = workspace.collect_once(&selected, request, output, &stop);
    let (asks, poll) = tokio::join!(server, poll);
    assert!(poll.is_err(), "the server hung up after the login");
    asks
}

#[tokio::test]
async fn the_guides_example_for_a_replica_asks_the_server_for_one() {
    let home = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    save_the_example(home.path(), listener.local_addr().unwrap().port());
    let provider = |spec: &ConnectionSpec, _: ProviderReadContext| {
        let native = culprit_mssql_provider::native_test_support::unencrypted_provider(spec)?;
        Ok(culprit_provider_roster::mssql::test_support::bind(native))
    };
    let declared = culprit_provider_roster::mssql::declaration();
    let registration =
        ProviderRegistration::new(MSSQL, Arc::new(provider), declared.construction, declared.recipes).unwrap();
    let workspace = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let workspace = workspace.with_provider(MSSQL, registration).unwrap();
    for (connection, asks) in [("shop", false), ("shop-replica", true)] {
        let output = home.path().join(format!("{connection}-poll"));
        assert_eq!(asks_for_a_replica(&workspace, connection, &listener, &output).await, asks, "{connection}");
    }
}
