//! Exercise the native session owner directly, before Core buffers or slices any page.
use super::{PostgresSnapshotReader, ScriptedSession, SourceShutdown, reader, request};
use culprit_read::NativePagedCapture;
use std::{
    future::Future,
    pin::pin,
    task::{Context, Waker},
};

async fn open() -> PostgresSnapshotReader<ScriptedSession> {
    let (mut native, _) = reader(&request(), true).await;
    native.describe().await.unwrap();
    native.begin().await.unwrap();
    native
}

#[tokio::test]
async fn the_admitted_native_statement_cannot_be_submitted_twice() {
    let mut native = open().await;
    let sent = native.query_count();
    assert!(native.begin().await.is_err());
    assert_eq!(native.query_count(), sent);
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
    assert!(native.fixture_io().original.closed);
}

#[tokio::test]
async fn an_undrained_stream_cannot_send_completion_queries() {
    let mut native = open().await;
    let batch = native.next_batch().await.unwrap();
    assert!(!batch.complete);
    let sent = native.query_count();
    assert!(native.recheck().await.is_err());
    assert_eq!(native.query_count(), sent);
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancelled_batch_cannot_resume_or_publish_a_final_header() {
    let mut native = open().await;
    native.fixture_io_mut().hold_batch = true;
    let sent = native.query_count();
    let pending = native.fixture_io().batches.len();
    {
        let mut batch = pin!(native.next_batch());
        assert!(batch.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
    }
    native.fixture_io_mut().hold_batch = false;
    assert!(native.next_batch().await.is_err());
    assert!(native.recheck().await.is_err());
    assert_eq!(native.fixture_io().batches.len(), pending);
    assert_eq!(native.query_count(), sent);
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
    assert!(native.fixture_io().original.closed);
}
