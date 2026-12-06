//! Replay the canonical resource history writer over the shared scripted native owner.
use super::scripted;
use culprit_core::{
    facts::mssql::{RetainedHistorySource, bind_reader_work},
    telemetry::*,
};
use culprit_mssql::resources::readable_history::MssqlResourceReplicaRole;
use culprit_mssql_provider::{ResourceHistorySelection, native_test_support::readonly_history_fixture};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::ResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn readonly_history_roundtrips_the_real_canonical_writer_and_eof_without_primary_alias_or_native_recollection() {
    let roster = culprit_portable_roster::builtin_roster();
    let request = request();
    let selection =
        ResourceHistorySelection::new(request.subject.clone(), request.bounds().unwrap(), request.budget.clone())
            .unwrap();
    let source =
        RetainedHistorySource::resources(Box::new(readonly_history_fixture(selection)), &request, bind_reader_work);
    let (_directory, mut outbox, manifest, output) =
        scripted::capture("readonly-member", request, Box::new(source)).await;
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert_eq!(manifest.source_queries, 9);
    let description = manifest.description.as_ref().unwrap();
    let SourceObservation::SampleHistory {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlReadableResources(history))),
        ..
    } = &description.observation
    else {
        panic!()
    };
    assert_eq!(history.observed_role, Some(MssqlResourceReplicaRole::HighAvailabilitySecondary));
    assert_eq!(description.observation.native_coverage_state().unwrap(), Some(culprit_core::SourceState::Partial));
    let attempt = outbox.attempt_receipt(&manifest.capture, None).await.unwrap();
    assert!(attempt.manifest_sha256.is_some());
    let verified = outbox.verify(&manifest.capture.observation_id).await.unwrap();
    assert_eq!(verified.status, CollectionStatus::Complete);
    let raw = std::fs::read_to_string(output.join(TelemetryStream::ResourceSamples.file_name())).unwrap();
    let mut rows = 0;
    for line in raw.lines() {
        let row: ExportedRecord = serde_json::from_str(line).unwrap();
        assert_eq!(
            row,
            ExportedRecord::new_in(
                description,
                &manifest.capture,
                row.record.clone(),
                roster.require(&description.target.engine()).unwrap()
            )
            .unwrap()
        );
        assert!(
            matches!(row.record,TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) if sample.replica_id.is_none())
        );
        rows += 1;
    }
    assert_eq!(rows, 2);
    let mut altered = raw.lines().map(|line| serde_json::from_str::<ExportedRecord>(line).unwrap()).collect::<Vec<_>>();
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) =
        &mut altered[0].record
    else {
        panic!()
    };
    sample.metrics[0].value = Some(42.0);
    let altered = altered.iter().map(|row| serde_json::to_string(row).unwrap() + "\n").collect::<String>();
    std::fs::write(output.join(TelemetryStream::ResourceSamples.file_name()), altered).unwrap();
    assert!(outbox.verify(&manifest.capture.observation_id).await.is_err());
}
