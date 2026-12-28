//! Genuine isolated Galera evidence through the installed adapter and sealed Outbox.

use culprit_model::Counter;
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset as MysqlDataset, reads::session::SESSION_SETUP_QUERIES,
};

use super::*;
use culprit_model::ObservationBounds;
use culprit_protocol::{CollectionStatus, CollectionTarget};

const MAX_FUTURE_BYTES: usize = 4096;

async fn verify_native_component() {
    let server = OwnedServer::open();
    assert_eq!(std::env::var("CULPRIT_MARIADB_GALERA_SINGLE_NODE").as_deref(), Ok("1"));
    let witness = support::galera_witness(&server.specification, &server.owner);
    assert!(std::mem::size_of_val(&witness) <= MAX_FUTURE_BYTES);
    let context = Box::pin(witness).await.expect("original owned Galera context");
    assert_eq!(context.metadata.enabled, Some(true), "genuine enabled Galera is required");
    let expected = std::env::var("CULPRIT_MARIADB_GALERA_SERVER_UID").expect("owned native server UID witness");
    assert_eq!(context.member.native.id, expected);
    let mut captures = OwnedCaptures::new().unwrap();
    let pending = capture(&server, &mut captures, MysqlDataset::Galera, &context, "owned-galera-node");
    assert!(std::mem::size_of_val(&pending) <= MAX_FUTURE_BYTES);
    let captured = Box::pin(pending).await;
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    assert_eq!(captured.manifest.source_queries, SESSION_SETUP_QUERIES + 10);
    let source = captured.manifest.description.as_ref().unwrap();
    assert_eq!(source.target, CollectionTarget::Shared(context.member.clone()));
    let (scope, context) = recorded(source).unwrap();
    assert!(context.has_qualified_local_owner());
    assert_eq!(context.database_writable, None);
    let snapshot = source.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 1);
    assert_eq!(snapshot.sources[0].state, culprit_model::coverage::SourceState::Collected);
    let [record] = captured.records.as_slice() else { panic!("one actual native Galera point") };
    let TelemetryRecord::Operational(row) = &record.record else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::MariadbGalera(point),
    )) = &row.body
    else {
        panic!()
    };
    assert!(scope.accepts_galera_point(&context, point));
    assert_eq!(point.ready, Some(true));
    assert_eq!(point.connected, Some(true));
    assert_eq!(point.component_status.as_deref(), Some("Primary"));
    assert_eq!(point.cluster_size, Some(Counter::new(1)));
    assert_eq!(point.local_state.as_deref(), Some("4"));
    assert_eq!(point.local_state_comment.as_deref(), Some("Synced"));
    assert!(point.node_uuid.as_ref().is_some_and(|value| value != "00000000-0000-0000-0000-000000000000"));
    assert!(
        point.receive_queue.is_some()
            && point.send_queue.is_some()
            && point.certification_failures.is_some()
            && point.applier_aborts.is_some()
    );
    assert!(
        ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
            .unwrap()
            .contains(&point.observed_from)
    );
    // No second collection/current context is used; all inspected facts came from this sealed original.
}

#[tokio::test]
#[ignore = "requires a genuine nonce-owned MariaDB single-node Galera component; supervisor owns one bootstrap and cleanup"]
async fn owned_galera_factory_outbox_retains_real_node_queues_totals_and_original_scope_without_cluster_health_claim() {
    let work = verify_native_component();
    assert!(std::mem::size_of_val(&work) <= MAX_FUTURE_BYTES);
    Box::pin(work).await;
}

#[test]
fn actual_native_work_futures_are_small_at_owned_query_capture_and_receipt_boundaries() {
    use culprit_model::SharedResourceIdentity;
    use culprit_mysql_knowledge::{instance::resource, reads::Flavor};
    let server = OwnedServer {
        specification: culprit_protocol::connection::ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(1),
            ..Default::default()
        },
        owner: String::new(),
    };
    let member: SharedResourceIdentity = resource(Flavor::Mariadb, "q83hHHfky00d9QAi5bwmy+JVlfE=").unwrap();
    let context = support::ClusterWitness { member, metadata: (), capture_budget: Default::default() };
    let mut captures = OwnedCaptures::new().unwrap();
    assert!(std::mem::size_of_val(&support::galera_witness(&server.specification, &server.owner)) <= MAX_FUTURE_BYTES);
    assert!(
        std::mem::size_of_val(&capture(&server, &mut captures, MysqlDataset::Galera, &context, "galera"))
            <= MAX_FUTURE_BYTES
    );
    assert!(std::mem::size_of_val(&verify_native_component()) <= MAX_FUTURE_BYTES);
}
