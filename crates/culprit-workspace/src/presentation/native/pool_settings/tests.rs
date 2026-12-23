use super::*;
use crate::presentation::waits::wire::pool_settings::value as public_json;
use crate::reports::fixtures::ReportFixture;
use culprit_model::disclosure::{QueryAccess, SqlDisclosure};
use culprit_model::t;

struct GrantedAccess;
impl QueryAccess for GrantedAccess {
    fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
        true
    }
}

fn granted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::at_publication(engine, &GrantedAccess)
}

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::redacted(engine)
}
use crate::capture_fixtures::pool_settings::PoolSettingsCase;
use crate::capture_fixtures::pool_settings::pool_settings_evidence;
use crate::{
    LocalCaptureAnalysisKind, LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, LocalPoolSettings,
    OutboxCaptureReader,
};
use culprit_model::limits::OperationGuard;
use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;
use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
async fn original(case: PoolSettingsCase) -> Box<LocalPoolSettings> {
    let (source, rows) = pool_settings_evidence(case);
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(crate::LocalCaptureRoute {
                id: "local-evidence",
                generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION,
            }),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PoolSettings,
            ),
            operation: guard.handle(),
        })
        .await
        .unwrap();
    assert_eq!(fixture.manifest.source_queries, 0);
    let LocalCapturedAnalysis::Mssql(crate::MssqlCapturedAnalysis::PoolSettings(result)) = result else { panic!() };
    result
}
#[tokio::test]
async fn markdown_scan_includes_the_pool_settings_and_their_qualifications() {
    let pool = original(PoolSettingsCase::Exact).await.report().clone();
    crate::presentation::native::assert_markdown_scan_section(pool_settings(&pool), "```", |scan| {
        scan.put_native_fixture(culprit_core::NativeDetail::PoolSettings(Box::new(pool)));
    });
}

#[tokio::test]
async fn canonical_original_to_cli_keeps_all_six_meanings_nullable_zero_and_source_qualifications() {
    for case in PoolSettingsCase::ALL {
        let original = original(case).await;
        let report = original.report();
        let text = pool_settings(report);
        let value = public_json(report, granted_policy());
        let redacted = public_json(report, redacted_policy());
        assert_eq!(redacted["member_database"], culprit_model::REDACTED_PLACEHOLDER);
        assert!(!redacted.to_string().contains("recorded-member"));
        assert!(text.contains(&report.summary));
        assert!(text.contains(&report.investigation));
        assert!(text.contains(&report.verify));
        for field in &report.fields {
            assert!(text.contains(&field.label));
            assert!(text.contains(&field.explanation));
        }
        assert_eq!(value["fields"].as_array().unwrap().len(), report.fields.len());
        assert_eq!(value["scope"], "pool");
        assert_eq!(value["member_database"], "recorded-member");
        assert!(text.contains("recorded-member") && text.contains("pool-logical-server"));
        if case == PoolSettingsCase::SingleDatabase {
            assert_eq!(value["target_scope"], "database");
            assert!(value["pool"].is_null());
            assert!(text.contains(&t!("view.pool_settings.summary.unpooled")));
        }
        for private in [
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
            "manifest_sha256",
            "source_scope_id",
        ] {
            assert!(!text.contains(private));
            assert!(!value.to_string().contains(private));
        }
        if case == PoolSettingsCase::Exact {
            assert_eq!(value["fields"][0]["native_value"], "0");
            assert!(value["fields"][3]["value"].is_null());
        }
    }
}
#[tokio::test]
async fn cli_bounds_every_native_name_field_and_final_action_without_terminal_control_injection() {
    let original = original(PoolSettingsCase::Exact).await;
    let mut report = original.report().clone();
    report.elastic_pool.as_mut().unwrap().native.id = format!("pool\n\u{1b}[31m{}", "p".repeat(2000));
    report.fields[0].explanation = "x".repeat(3000);
    report.fields.extend(report.fields.clone());
    report.limitations = vec!["l".repeat(3000); 12];
    report.verify = format!("verify-{}", "v".repeat(3000));
    let text = pool_settings(&report);
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("\\n\\u{1b}"));
    assert!(!text.contains(&"x".repeat(1025)));
    assert!(!text.contains(&"v".repeat(1025)));
    assert!(text.contains("verify-"));
    let value = public_json(&report, granted_policy());
    assert_eq!(value["fields"].as_array().unwrap().len(), 6);
    assert_eq!(value["fields_available"], 12);
    assert_eq!(value["fields_limited"], true);
    assert_eq!(value["limitations"].as_array().unwrap().len(), 8);
}

#[tokio::test]
async fn captured_pool_settings_keys_field_references_on_stats_and_keeps_digest_on_query() {
    use crate::presentation::mask::IdentityMasker;
    use crate::presentation::waits::wire::pool_settings::captured_with;
    use crate::redaction_ingress::RedactionIngress;
    use culprit_model::SensitiveKind;

    let analysis = original(PoolSettingsCase::Exact).await;
    let ingress = RedactionIngress::from_test_secret(&culprit_model::Secret::from("42".repeat(32))).unwrap();
    let masker = IdentityMasker::keyed(ingress);

    let on_query = captured_with(&analysis, Some(granted_policy()), &masker).unwrap();
    let on_stats = captured_with(&analysis, Some(redacted_policy()), &masker).unwrap();

    let query_fields = on_query["pool_settings"]["fields"].as_array().expect("query fields");
    let stats_fields = on_stats["pool_settings"]["fields"].as_array().expect("stats fields");
    assert!(!query_fields.is_empty(), "PoolSettingsCase::Exact must produce fields");
    assert_eq!(query_fields.len(), stats_fields.len());

    for (q_field, s_field) in query_fields.iter().zip(stats_fields.iter()) {
        let name = q_field["key"].as_str().expect("field key");
        let raw_ref = analysis.reference(name).unwrap().key().unwrap();
        let expected_token = masker.mask(SensitiveKind::NativeIdentity, &raw_ref);

        assert_eq!(q_field["reference"], raw_ref, "Query must preserve raw digest reference for {name}");
        assert_eq!(
            s_field["reference"], expected_token,
            "Stats must key pool_settings fields[].reference via IdentityMasker for {name}"
        );
        assert!(
            s_field["reference"].as_str().is_some_and(|r| r.starts_with("redacted-")),
            "Stats reference must be a keyed redacted token: {s_field}"
        );
        assert!(
            !on_stats.to_string().contains(&raw_ref),
            "Stats pool_settings leaked raw evidence reference digest `{raw_ref}`"
        );
    }
}
