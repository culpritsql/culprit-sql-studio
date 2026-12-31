use crate::mysql::{Provider, TelemetryRequest};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mysql_provider::native_test_support as support;
use culprit_native_collector::collector::{
    analytical::test_support::native_capture::{Captured, OwnedCaptures},
    capture::SourceFactory,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::{CollectionStatus, CollectionSubject};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

#[path = "connection_admission.rs"]
mod connection_admission;
#[path = "innodb_waits.rs"]
mod innodb_waits;
#[path = "kept_answers.rs"]
mod kept_answers;
#[path = "locked_tables.rs"]
mod locked_tables;
#[path = "purge_backlog.rs"]
mod purge_backlog;
#[path = "row_queues.rs"]
mod row_queues;
#[path = "scripted_rows.rs"]
mod scripted_rows;

/// As many new errors between two reads as an incident needs.
const NEW_ERRORS: u32 = 10;

pub(super) struct OwnedServer {
    pub(super) specification: ConnectionSpec,
    pub(super) owner: String,
}

impl OwnedServer {
    pub(super) fn open() -> Self {
        Self {
            owner: std::env::var("CULPRIT_SMOKE_OWNER").expect("owned supervisor nonce"),
            specification: ConnectionSpec {
                engine: Some(engine_ids::MYSQL),
                host: "127.0.0.1".into(),
                port: Some(std::env::var("CULPRIT_MYSQL_TEST_PORT").expect("owned fixture port").parse().unwrap()),
                user: Some(std::env::var("CULPRIT_MYSQL_TEST_USER").unwrap_or("root".into())),
                password: Some(std::env::var("CULPRIT_MYSQL_TEST_PASSWORD").expect("owned fixture password").into()),
                database: Some("culprit_smoke".into()),
                ..Default::default()
            },
        }
    }

    async fn control(&self) -> support::Conn {
        support::open_operational_control(&self.specification, &self.owner).await.expect("owned control session")
    }

    async fn capture(&self, captures: &mut OwnedCaptures, label: &str) -> Box<Captured> {
        self.capture_request(captures, label, operational()).await
    }

    fn reader(&self) -> OperationalSource {
        OperationalSource(Arc::from(crate::mysql::real_server::provider(&self.specification).unwrap()))
    }

    pub(super) async fn capture_request(
        &self,
        captures: &mut OwnedCaptures,
        label: &str,
        request: CollectionRequest,
    ) -> Box<Captured> {
        Box::pin(self.reader().capture(captures, label, request)).await
    }
}

fn operational() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: Default::default(),
    }
}

#[derive(Clone)]
struct OperationalSource(Arc<dyn Provider>);

impl OperationalSource {
    async fn capture(&self, captures: &mut OwnedCaptures, label: &str, request: CollectionRequest) -> Box<Captured> {
        let captured = Box::new(
            Box::pin(captures.capture(label, request, &CancellationToken::new(), |_| self.clone())).await.unwrap(),
        );
        assert_eq!(captured.manifest.status, CollectionStatus::Complete);
        captured
    }
}

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for OperationalSource {
    fn capture_admission(
        &self,
    ) -> Arc<dyn culprit_native_collector::collector::capture::CaptureAdmission<BuiltinCaptureFiles>> {
        crate::mysql::real_server::capture_roster()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.0
            .as_telemetry()
            .ok_or_else(|| CollectionStop::InvalidPage.error())?
            .telemetry_source(TelemetryRequest::Ordinary(request))
    }
}

/// With what the counters show since the read before.
fn after_the_read(before: &DiagnosticOriginalEvidence, now: DiagnosticOriginalEvidence) -> DiagnosticOriginalEvidence {
    now.with_counter_predecessors(None, std::slice::from_ref(before.counter_frame().unwrap())).unwrap()
}

fn original_evidence(captured: &Captured) -> DiagnosticOriginalEvidence {
    let refs = (0..captured.records.len()).map(|index| captured.reference(index).unwrap()).collect::<Vec<_>>();
    let rows = refs
        .iter()
        .zip(&captured.records)
        .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect::<Vec<_>>();
    DiagnosticOriginalEvidence::new(captured.source().unwrap(), &captured.capture_ref().unwrap(), &rows).unwrap()
}
