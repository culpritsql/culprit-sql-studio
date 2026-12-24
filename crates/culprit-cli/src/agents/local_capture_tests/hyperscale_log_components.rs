use super::*;
use culprit_model::coverage::StateSourceCoverage;
use culprit_protocol::SourceShutdown;
use culprit_workspace::LocalCaptureAnalysisKind;
use culprit_workspace::fixture_admission::recorded::hyperscale_log_component_evidence_cases;

fn component_originals(count: usize) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, rows) = hyperscale_log_component_evidence_cases().remove(0);
    let TelemetryRecord::Operational(template) = &rows[0] else { panic!() };
    let rows = (0..count)
        .map(|index| {
            let mut row = template.clone();
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::HyperscaleLogComponent(point),
            )) = &mut row.body
            else {
                panic!()
            };
            point.component_id = format!("{index:08x}-2222-3333-4444-555555555555");
            row.key = point.key().unwrap();
            TelemetryRecord::Operational(row)
        })
        .collect();
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.records = count as u32;
    header.sources[0] = StateSourceCoverage::collected(header.sources[0].source.clone(), count as u32);
    (source, rows)
}
#[tokio::test]
async fn original_component_capture_reaches_real_mcp_action_in_english_with_bounded_details_and_no_raw_proof() {
    for (index, (source, rows)) in
        hyperscale_log_component_evidence_cases().into_iter().chain([component_originals(7)]).enumerate()
    {
        let coverage = source.observation.snapshot().unwrap().sources[0].clone();
        let from = source.observation.snapshot().unwrap().observed_from.clone();
        let until = source.observation.snapshot().unwrap().observed_until.clone();
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let native_calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, native_calls.clone());
        let (error, result) = culprit_model::i18n::scope_async(
            "fr",
            analyze(
                &server,
                &fixture.manifest.capture.observation_id,
                LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                    culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents,
                )),
            ),
        )
        .await;
        assert!(!error, "{index}: {result}");
        let view = &result["hyperscale_log_components"];
        let cell = |values: &serde_json::Value, key: &str| {
            values.as_array().unwrap().iter().find(|value| value["key"] == key).map(|value| value["cell"].clone())
        };
        assert_eq!(
            view["header"]["title"]["text"],
            culprit_model::i18n::scope("en", || culprit_model::t!("view.hyperscale_log_components.title"))
        );
        assert_eq!(view["header"]["sources"][0]["state"], json!(coverage.state));
        let values = &view["body"]["values"];
        assert_eq!(cell(values, "observed_from").unwrap(), json!({"kind":"time","at":from}));
        assert_eq!(cell(values, "observed_until").unwrap(), json!({"kind":"time","at":until}));
        if coverage.state != culprit_model::SourceState::Unavailable {
            assert_eq!(view["header"]["observed_rows"], coverage.records);
            assert_eq!(
                cell(values, "source_rows").unwrap(),
                json!({"kind":"counter","value":coverage.records.to_string()})
            );
        }
        assert_eq!(view["entries"], json!({"available":coverage.records,"presented":coverage.records.min(5)}));
        assert_eq!(view["body"]["entries"].as_array().unwrap().len() as u32, coverage.records.min(5));
        assert_eq!(result["local_verification_bytes"], fixture.original_bytes());
        if index == 0 {
            let entries = &view["body"]["entries"];
            let text = |key| cell(&entries[0]["values"], key).unwrap()["text"]["text"].clone();
            assert_eq!(text("current_max_log_rate_bps"), "9007199254740993 B/s");
            assert_eq!(text("catchup_rate_bps"), "0 B/s");
            assert_eq!(
                cell(&entries[0]["values"], "last_reported_time_without_offset").unwrap(),
                json!({"kind":"local-time","at":"2026-11-18T12:00:00.003"})
            );
            assert_eq!(cell(&entries[1]["values"], "replica_id").unwrap(), json!({"kind":"missing"}));
        }
        let text = result.to_string();
        for private in [
            "manifest_sha256",
            "source_sha256",
            "payload_sha256",
            "qualifiers",
            "fixture.invalid",
            "same-read-native-process-epoch",
            "native-hs-logical-database",
            "database_incarnation",
        ] {
            assert!(!text.contains(private), "{index}: {private}");
        }
        assert!(text.len() <= 64 * 1024);
        assert_eq!(native_calls.load(Ordering::SeqCst), 0);
        let (error, again) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents,
            )),
        )
        .await;
        assert!(!error);
        assert_eq!(result, again, "original capture/position references remain stable");
    }
}
#[tokio::test]
async fn corrupt_original_component_values_and_unconfirmed_sources_never_return_derived_mcp_fallbacks() {
    for failure in ["corrupt", "unconfirmed"] {
        let (source, rows) = hyperscale_log_component_evidence_cases().remove(0);
        let shutdown = if failure == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent };
        let mut fixture = LocalCaptureFixture::with_shutdown(source, rows, shutdown).await;
        if failure == "corrupt" {
            let path = fixture.capture_directory.join(&fixture.manifest.files[0].file);
            let before = std::fs::read_to_string(&path).unwrap();
            let changed = before.replace("9007199254740993", "9007199254740994");
            assert_ne!(before, changed);
            assert_eq!(before.len(), changed.len());
            std::fs::write(path, changed).unwrap();
        }
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, result) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents,
            )),
        )
        .await;
        assert!(error, "{failure}");
        assert!(result.get("hyperscale_log_components").is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
