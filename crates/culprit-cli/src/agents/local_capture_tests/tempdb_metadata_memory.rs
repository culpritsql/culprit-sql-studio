use super::*;
use culprit_model::coverage::StateSourceCoverage;
use culprit_workspace::LocalCaptureAnalysisKind;
use culprit_workspace::fixture_admission::cases::TempdbMetadataMemoryCase;
use culprit_workspace::fixture_admission::recorded::tempdb_metadata_memory_evidence;

#[tokio::test]
async fn metadata_local_action_preserves_disabled_unknown_and_partial_native_evidence_without_source_calls_or_private_proof()
 {
    for case in TempdbMetadataMemoryCase::ALL {
        let (source, mut records) = tempdb_metadata_memory_evidence(case);
        for record in &mut records {
            if let TelemetryRecord::Operational(row) = record
                && let culprit_core::ObservationBody::CounterSet(sample) = &mut row.body
            {
                sample.properties.insert("private_unused_proof".into(), "private-metadata-proof-canary".into());
                sample.properties.insert("private_unused_sql".into(), "SELECT 'private-metadata-sql-canary'".into());
            }
        }
        let expected = source.observation.snapshot().unwrap().sources[0].clone();
        let mut fixture = LocalCaptureFixture::snapshot(source, records).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::TempdbMetadataMemory,
            )),
        )
        .await;
        assert!(!error, "{case:?}: {value}");
        assert_eq!(value["analysis"], "tempdb_metadata_memory");
        assert_eq!(value["historical_context"], true);
        assert_eq!(value["independent_shared_scope"], true);
        assert_eq!(value["native_scope_qualified"], true);
        assert_eq!(value["local_verification_bytes"], fixture.original_bytes());
        let report = &value["tempdb_metadata_memory"];
        assert_eq!(report["header"]["sources"][0]["state"], json!(expected.state));
        assert_eq!(report["header"]["observed_rows"], expected.records);
        let shown = |key| section_cell(&report["body"], key).unwrap();
        assert_eq!(shown("source_rows"), json!({"kind":"counter","value":expected.records.to_string()}));
        assert_eq!(shown("tempdb_created_without_offset"), json!({"kind":"local-time","at":"2020-01-01T14:00:00.003"}));
        assert_eq!(shown("feature_observed_at"), json!({"kind":"time","at":"2020-01-01T12:00:00.2Z"}));
        if matches!(case, TempdbMetadataMemoryCase::Reserved | TempdbMetadataMemoryCase::NativePartial) {
            assert_eq!(shown("metadata_enabled"), json!({"kind":"code","code":"1"}));
            let entry = &report["body"]["entries"][0];
            for (key, bytes) in [("allocated_bytes", "9007199254740993"), ("used_bytes", "9007199254740992")] {
                assert_eq!(section_cell(entry, key).unwrap(), json!({"kind":"counter","value":bytes}));
            }
            assert_eq!(
                section_cell(entry, "observed_at").unwrap(),
                json!({"kind":"time","at":"2020-01-01T12:00:00.5Z"})
            );
            assert!(entry["explanation"]["text"].as_str().is_some_and(|text| !text.is_empty()));
            for advice in ["investigation", "verification"] {
                assert_eq!(entry[advice].as_array().unwrap().len(), 1);
            }
        } else {
            assert!(report["body"]["entries"].as_array().unwrap().is_empty());
            let disabled = case == TempdbMetadataMemoryCase::Disabled;
            assert_eq!(
                shown("metadata_enabled"),
                if disabled { json!({"kind":"code","code":"0"}) } else { json!({"kind":"missing"}) }
            );
        }
        let text = value.to_string();
        for private in [
            "private-metadata-proof-canary",
            "private-metadata-sql-canary",
            "manifest_sha256",
            "source_sha256",
            "payload_sha256",
            "qualifiers",
            "native-instance-a",
            "native-instance-namespace",
        ] {
            assert!(!text.contains(private), "{case:?}: {private}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            analyze(
                &server,
                &fixture.manifest.capture.observation_id,
                LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                    culprit_mssql_portable::capture::LabelledSection::TempdbMetadataMemory
                ))
            )
            .await
            .1,
            value
        );
    }
}

#[tokio::test]
async fn metadata_local_action_caps_five_consumers_without_changing_native_counts_or_exposing_omitted_context() {
    let (mut source, records) = tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::Reserved);
    let feature = records[0].clone();
    let TelemetryRecord::Operational(template) = &records[1] else { panic!() };
    let mut rows = vec![feature];
    for index in 0..7 {
        let mut row = template.clone();
        let culprit_core::ObservationBody::CounterSet(sample) = &mut row.body else { panic!() };
        sample.identity.id = (42 + index).to_string();
        sample.properties.insert("memory_consumer_desc".into(), format!("consumer-{index}"));
        row.key = sample.key().unwrap();
        rows.push(TelemetryRecord::Operational(row));
    }
    rows.push(records[2].clone());
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.records = rows.len() as u32;
    header.sources[0] = StateSourceCoverage::observed(
        culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id.into(),
        8,
        true,
    );
    let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
    drop(fixture.outbox.take());
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server(&fixture, calls.clone());
    let (error, value) = analyze(
        &server,
        &fixture.manifest.capture.observation_id,
        LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
            culprit_mssql_portable::capture::LabelledSection::TempdbMetadataMemory,
        )),
    )
    .await;
    assert!(!error, "{value}");
    let report = &value["tempdb_metadata_memory"];
    assert_eq!(value["native_rows"], 9, "the full original also retains its independent native counter");
    assert_eq!(report["header"]["observed_rows"], 8, "one feature point plus seven consumers");
    assert_eq!(report["entries"], json!({"available":7,"presented":5}));
    assert_eq!(report["body"]["entries"].as_array().unwrap().len(), 5);
    assert!(!value.to_string().contains("consumer-5"));
    assert!(!value.to_string().contains("consumer-6"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
