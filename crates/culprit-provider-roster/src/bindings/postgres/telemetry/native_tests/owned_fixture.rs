//! Shared owned-loopback admission and actual collector receipts; fixture-specific writers live elsewhere.

use super::Factory;
use culprit_admission::SourceGate;
use culprit_core::telemetry::*;
use culprit_model::plan::digest;
use culprit_native_collector::collector::capture::collect;
use culprit_native_collector::collector::capture::collect_once;
use culprit_native_collector::collector::outbox::Outbox;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::{CollectionStatus, DiagnosticEvidenceRef, OutboxLimits, SourceShutdown};
use tokio_util::sync::CancellationToken;

pub(super) use culprit_postgres_provider::native_test_support::{owner, specification};

pub(super) struct Captured {
    pub manifest: CollectionManifest,
    pub manifest_sha256: String,
    pub records: Vec<ExportedRecord>,
    _owner: Option<(Outbox, tempfile::TempDir)>,
}

pub(super) async fn capture(
    specification: &ConnectionSpec,
    request: CollectionRequest,
    cancellation: &CancellationToken,
) -> Captured {
    let factory = Factory(crate::postgres::PostgresBinding::new(specification).unwrap());
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("capture");
    let result = collect_once(&SourceGate::default(), &factory, request, &output, cancellation).await;
    assert_eq!(factory.0.source_shutdown(), SourceShutdown::Quiescent);
    let manifest = result.expect("native capture");
    completed(&output, manifest)
}

/// A diagnostic parent must be acquired under an actual durable revision, not relabeled after collection.
pub(super) async fn capture_parent(
    specification: &ConnectionSpec,
    request: CollectionRequest,
    cancellation: &CancellationToken,
) -> Captured {
    let directory = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        culprit_native_collector::collector::capture::test_capture_admission(),
        &directory.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let mut captured = capture_reserved(&mut outbox, specification, request, cancellation).await;
    captured._owner = Some((outbox, directory));
    captured
}

pub(super) async fn capture_reserved(
    outbox: &mut Outbox,
    specification: &ConnectionSpec,
    request: CollectionRequest,
    cancellation: &CancellationToken,
) -> Captured {
    let factory = Factory(crate::postgres::PostgresBinding::new(specification).unwrap());
    let mut lease = outbox.reserve("owned-native-parent", &request).await.unwrap();
    // A collector does the same. The queue takes no part of a log from a capture that didn't ask it where the last one ended.
    factory.0.follow_logs(Some(lease.log_positions()));
    let identity = lease.identity().clone();
    let output = lease.directory().to_owned();
    let result =
        collect(&SourceGate::default(), &factory, request, &output, identity.clone(), cancellation, Some(&mut lease))
            .await;
    assert_eq!(factory.0.source_shutdown(), SourceShutdown::Quiescent);
    let manifest = result.expect("native diagnostic parent capture");
    assert_eq!(manifest.capture, identity);
    assert!(manifest.capture.revision.is_some(), "the actual acquisition owns its durable revision");
    lease.finish().await.unwrap();
    // Retain the sealed representation that later readback authenticates, including native numeric metadata.
    let manifest = outbox.verify(&identity.observation_id).await.unwrap();
    assert_eq!(manifest.capture, identity);
    completed(&output, manifest)
}

fn completed(output: &std::path::Path, manifest: CollectionManifest) -> Captured {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    assert_eq!(
        manifest.status,
        CollectionStatus::Complete,
        "description admitted: {}; native statements: {}",
        manifest.description.is_some(),
        manifest.source_queries
    );
    let source = manifest.description.as_ref().expect("original native source");
    let mut records = Vec::new();
    for file in &manifest.files {
        for line in std::fs::read_to_string(output.join(&file.file)).unwrap().lines() {
            let exported: ExportedRecord = serde_json::from_str(line).unwrap();
            assert_eq!(exported.record.stream(), file.stream);
            assert_eq!(
                exported,
                ExportedRecord::new_in(
                    source,
                    &manifest.capture,
                    exported.record.clone(),
                    roster.require(&source.target.engine()).unwrap()
                )
                .unwrap()
            );
            records.push(exported);
        }
    }
    assert_settled(manifest.read_metrics.as_ref().unwrap(), manifest.source_queries);
    let manifest_sha256 = digest(&std::fs::read(output.join("manifest.json")).unwrap());
    Captured { manifest, manifest_sha256, records, _owner: None }
}

impl Captured {
    pub(super) fn original_evidence(&self) -> DiagnosticOriginalEvidence {
        let references = (0..self.records.len()).map(|i| self.reference(i)).collect::<Vec<_>>();
        let rows = references
            .iter()
            .zip(&self.records)
            .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.record })
            .collect::<Vec<_>>();
        DiagnosticOriginalEvidence::new(self.source(), &references[0].capture_ref(), &rows).unwrap()
    }

    pub(super) fn census(&self) -> culprit_protocol::reports::session_census_report::SessionCensusReport {
        let original = self
            .records
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let TelemetryRecord::Activity(observation) = &row.record else { panic!("one native Activity source") };
                (observation.as_ref(), self.reference(index))
            })
            .collect::<Vec<_>>();
        let rows = original
            .iter()
            .map(|(observation, reference)| ActivityFrameRow { observation, reference: Some(reference) })
            .collect::<Vec<_>>();
        let frame = ActivityFrameEvidence::new(self.source(), &rows, true).unwrap();
        culprit_core::analysis::session_census::explain_frame(&frame).unwrap()
    }

    pub(super) async fn verify_original(&mut self) {
        let (outbox, _) = self._owner.as_mut().expect("the original durable Outbox owner remains held");
        let retained = outbox.verify(&self.manifest.capture.observation_id).await.unwrap();
        assert_eq!(serde_json::to_value(retained).unwrap(), serde_json::to_value(&self.manifest).unwrap());
        for (index, row) in self.records.iter().enumerate() {
            self.reference(index).validate_canonical_record(self.source(), &row.record).unwrap();
        }
    }

    pub(super) async fn followup(
        &mut self,
        specification: &ConnectionSpec,
        request: CollectionRequest,
        cancellation: &CancellationToken,
    ) -> Captured {
        let (outbox, _) = self._owner.as_mut().expect("the actual original Outbox owns focused authentication");
        capture_reserved(outbox, specification, request, cancellation).await
    }

    pub(super) fn source(&self) -> &CollectionDescription {
        self.manifest.description.as_ref().unwrap()
    }

    pub(super) fn reference(&self, index: usize) -> DiagnosticEvidenceRef {
        let exported = &self.records[index];
        let ordinal =
            self.records[..index].iter().filter(|row| row.record.stream() == exported.record.stream()).count() as u32;
        DiagnosticEvidenceRef::from_export(self.source(), &self.manifest_sha256, exported, ordinal).unwrap()
    }
}

pub(super) fn metrics_are_settled(metrics: &ReadWorkMetrics, queries: u32) -> bool {
    metrics.is_valid()
        && !metrics.has_unconfirmed_work()
        && metrics.active_tasks == 0
        && metrics.untracked_tasks == 0
        && metrics.templates.iter().map(|template| template.completed_tasks).sum::<u32>() == queries
}
pub(super) fn assert_settled(metrics: &ReadWorkMetrics, queries: u32) {
    assert!(
        metrics_are_settled(metrics, queries),
        "the original native metrics must prove every dispatched task settled"
    );
}

use crate::{ScanSource as _, TelemetryProvider as _};
