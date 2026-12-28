use super::operational::OwnedServer;
use crate::mysql::captures::replication_tests::recorded;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::*;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_mysql_provider::native_test_support as support;
use culprit_native_collector::collector::analytical::test_support::native_capture::{Captured, OwnedCaptures};
use culprit_protocol::CollectionSubject;

mod galera;
mod group_replication;

fn capture<'a, W>(
    server: &'a OwnedServer,
    captures: &'a mut OwnedCaptures,
    dataset: MysqlDataset,
    witness: &support::ClusterWitness<W>,
    label: &'a str,
) -> impl std::future::Future<Output = Box<Captured>> + use<'a, W> {
    let request = CollectionRequest {
        subject: CollectionSubject::Shared { resource: witness.member.clone() },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mysql(dataset))),
        budget: witness.capture_budget.clone(),
    };
    server.capture_request(captures, label, request)
}
