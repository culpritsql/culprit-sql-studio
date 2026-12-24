use super::*;
use culprit_workspace::LocalCaptureAnalysisKind;
use culprit_workspace::fixture_admission::cases::PoolSettingsCase;
use culprit_workspace::fixture_admission::recorded::pool_settings_evidence;
#[tokio::test]
async fn actual_local_mcp_pool_analysis_keeps_original_settings_references_scope_and_unknowns_without_native_factory_work()
 {
    for case in PoolSettingsCase::ALL {
        let (source, rows) = pool_settings_evidence(case);
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let original = std::fs::read(fixture.capture_directory.join("manifest.json")).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::PoolSettings,
            )),
        )
        .await;
        assert!(!error, "{value}");
        assert_eq!(value["analysis"], "pool_settings");
        assert_eq!(value["historical_context"], true);
        let report = &value["pool_settings"];
        let values = report["body"]["values"].as_array().unwrap();
        let cell = |key: &str| values.iter().find(|value| value["key"] == key).map(|value| &value["cell"]);
        if matches!(case, PoolSettingsCase::Denied | PoolSettingsCase::MissingLayout) {
            assert_eq!(report["header"]["status"], "unavailable");
            assert_eq!((cell("member_database"), cell("min_cpu")), (None, None));
        } else {
            assert_eq!(cell("member_database").unwrap()["value"], "recorded-member");
            let pooled = !matches!(
                case,
                PoolSettingsCase::SingleDatabase
                    | PoolSettingsCase::MembershipDenied
                    | PoolSettingsCase::MembershipUnavailable
            );
            assert_eq!(
                cell("elastic_pool").map(|cell| &cell["value"]),
                pooled.then_some(&json!("recorded-elastic-pool"))
            );
        }
        if case == PoolSettingsCase::Exact {
            assert_eq!(cell("min_cpu").unwrap(), &json!({"kind":"number","value":0.0,"unit":"ratio"}));
            assert_eq!(cell("min_memory").unwrap(), &json!({"kind":"missing"}));
        }
        for private in ["manifest_sha256", "source_scope_id", "logical_database_guid", "physical_database_guid"] {
            assert!(!value.to_string().contains(private), "{private}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.manifest.source_queries, 0);
        assert_eq!(std::fs::read(fixture.capture_directory.join("manifest.json")).unwrap(), original);
    }
}
