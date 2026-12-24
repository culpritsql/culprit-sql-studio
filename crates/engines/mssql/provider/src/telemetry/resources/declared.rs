//! What the retained history of a database, of a pool and of a managed instance sends.
use super::*;
use crate::{
    resources::test_support::FakeRead,
    telemetry::{
        held::tests::{Captured, budget},
        history_tests::declared::captured,
    },
};
use culprit_mssql_knowledge::capture_recipes::CaptureRead;

async fn drained<S: ResourceScope>(read: &CaptureRead, server: &str, mut source: fixtures::Reader<S>) -> Captured {
    source.observe().await.unwrap();
    let mut cursor = None;
    loop {
        let ResourceHistoryPage::Page { next_cursor, .. } =
            source.read_page(TelemetryStream::ResourceSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("the history stopped")
        };
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert!(source.recheck().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    captured(read, server, &source.read.session().calls)
}

pub(in crate::telemetry) async fn resources(read: &CaptureRead, shared: bool) -> Vec<Captured> {
    if shared {
        return vec![drained(read, "an elastic pool", pool_tests::approved(budget(read))).await];
    }
    let member = FakeRead::new(readable_member::replay_fixture::replies(1)).with_generation(1);
    vec![
        drained(read, "a database that writes", tests::approved(budget(read), false)).await,
        drained(read, "a readable member", fixtures::database(member, budget(read))).await,
    ]
}

pub(in crate::telemetry) async fn managed_instance(read: &CaptureRead) -> Vec<Captured> {
    let calls = managed_instance::tests::calls(&budget(read)).await;
    vec![captured(read, "a managed instance", &calls)]
}
