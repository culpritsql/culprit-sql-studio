//! Collect one source that a test has already opened into an outbox. It can't be opened a second time.

use culprit_admission::SourceGate;
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_mssql::row::invalid_data;
use culprit_native_collector::collector::{
    capture::{self, CaptureAdmission, SourceFactory},
    outbox::Outbox,
};
use culprit_protocol::OutboxLimits;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

pub(super) struct SingleSource {
    request: CollectionRequest,
    source: Mutex<Option<Box<TelemetrySource>>>,
}

impl SingleSource {
    pub(super) fn new(request: CollectionRequest, source: Box<TelemetrySource>) -> Self {
        Self { request, source: Mutex::new(Some(source)) }
    }
}

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for SingleSource {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        culprit_native_collector::collector::capture::test_capture_admission()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        if *request != self.request {
            return Err(invalid_data());
        }
        self.source.lock().map_err(|_| invalid_data())?.take().ok_or_else(invalid_data)
    }
}

pub(super) async fn capture(
    connection: &str,
    request: CollectionRequest,
    source: Box<TelemetrySource>,
) -> (tempfile::TempDir, Outbox, CollectionManifest, PathBuf) {
    let factory = SingleSource::new(request.clone(), source);
    let directory = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        Arc::new(culprit_portable_roster::builtin_roster()),
        &directory.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    let mut lease = outbox.reserve(connection, &request).await.unwrap();
    let identity = lease.identity().clone();
    let output = lease.directory().to_owned();
    let manifest =
        capture::collect(&SourceGate::default(), &factory, request, &output, identity, &cancellation, Some(&mut lease))
            .await
            .unwrap();
    lease.finish().await.unwrap();
    assert!(factory.source.lock().unwrap().is_none(), "collector owns the fixture's only native reader");
    (directory, outbox, manifest, output)
}
