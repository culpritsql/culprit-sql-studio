//! Existing provider factory and sealed snapshot receipt reader shared by owned native controls.

use crate::mysql::real_server::channel_replication::required;
use crate::mysql::{Provider, TelemetryRequest};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::plan::digest;
use culprit_native_collector::collector::capture::SourceFactory;
use culprit_protocol::{CollectionBudget, CollectionStatus};
use std::path::Path;

pub(super) struct Factory(pub(super) Box<dyn Provider>);

#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for Factory {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<
        dyn culprit_native_collector::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    > {
        crate::mysql::real_server::capture_roster()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.0.as_telemetry().unwrap().telemetry_source(TelemetryRequest::Ordinary(request))
    }
}

pub(super) struct Capture {
    pub manifest: CollectionManifest,
    pub records: Vec<ExportedRecord>,
}

pub(super) fn read_capture(manifest: CollectionManifest, budget: &CollectionBudget, output: &Path) -> Capture {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(manifest.source_queries <= budget.max_queries);
    let TelemetryCollection::Snapshot(dataset) = manifest.request.collection() else {
        panic!("original native snapshot request");
    };
    let mut records = Vec::new();
    for file in &manifest.files {
        assert_eq!(file.stream, dataset.stream());
        let bytes = std::fs::read(output.join(&file.file)).expect("native capture file");
        assert_eq!(file.bytes as usize, bytes.len());
        if let Some(hash) = &file.sha256 {
            assert_eq!(hash, &digest(&bytes), "sealed native file receipt");
        }
        let exported = std::str::from_utf8(&bytes)
            .expect("native NDJSON")
            .lines()
            .map(|line| serde_json::from_str::<ExportedRecord>(line).expect("typed native exported record"))
            .collect::<Vec<_>>();
        assert_eq!(file.rows as usize, exported.len());
        for row in exported {
            assert_eq!(row.capture, manifest.capture);
            assert_eq!(row.batch_id, file.batch_id);
            assert!(row.record.is_valid());
            if manifest.status == CollectionStatus::Complete {
                let source = manifest.description.as_ref().expect("completed native source");
                let canonical = required(
                    ExportedRecord::new_in(
                        source,
                        &manifest.capture,
                        row.record.clone(),
                        roster.require(&source.target.engine()).unwrap(),
                    ),
                    "canonical native export",
                );
                assert_eq!(serde_json::to_value(&row).unwrap(), serde_json::to_value(canonical).unwrap());
            }
            records.push(row);
        }
    }
    assert!(
        manifest.read_metrics.as_ref().is_some_and(|metrics| metrics.is_valid() && !metrics.has_unconfirmed_work())
    );
    Capture { manifest, records }
}
