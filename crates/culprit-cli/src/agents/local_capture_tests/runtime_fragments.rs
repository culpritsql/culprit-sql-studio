use super::*;
use culprit_model::valid_digest;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_workspace::fixture_admission::recorded::runtime_fragment_with_missing_mean;
#[tokio::test]
async fn runtime_mcp_reuses_original_local_history_and_keeps_unknown_means_exact_counts_and_endpoint_units_without_sql_or_native_proofs()
 {
    let (mut source, mut records) = runtime_fragment_with_missing_mean();
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.engine = culprit_portable_roster::engine_ids::MSSQL;
    let mut query_id = None;
    records.retain_mut(|record| match record {
        TelemetryRecord::QueryDefinition(query) => {
            let id = query.identity.definition_id(&source).unwrap();
            query.id = id.clone();
            query_id = Some(id);
            true
        }
        TelemetryRecord::PlanDefinition(_) => false,
        TelemetryRecord::QueryRuntime(_) => true,
        _ => false,
    });
    for record in &mut records {
        if let TelemetryRecord::QueryRuntime(runtime) = record {
            runtime.key.references.plan = None;
            if let Some(query) = &mut runtime.key.references.query {
                query.definition_id = query_id.clone();
            }
        }
    }
    let mut fixture = LocalCaptureFixture::query_history(source, records).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server(&fixture, calls.clone());
    drop(fixture.outbox.take());
    let (error, value) =
        analyze(&server, &fixture.manifest.capture.observation_id, own(MssqlReportKind::RuntimeFragments)).await;
    assert!(!error, "{value}");
    let report = &value["runtime_fragments"];
    assert_eq!(report["entries_presented"], 2);
    assert_eq!(report["entries"][0]["executions"], "2");
    assert_eq!(report["entries"][1]["executions"], "3");
    assert_eq!(
        report["entries"][0]["metrics"][0]["statistics"][0]["text"],
        culprit_model::t!("view.runtime_fragments.unknown")
    );
    assert!(report["entries"][0]["metrics"][0]["statistics"][1]["text"].as_str().unwrap().contains("9007199254740993"));
    for entry in report["entries"].as_array().unwrap() {
        assert!(valid_digest(entry["reference"].as_str().unwrap()));
    }
    assert!(!value.to_string().contains("fixture-private-literal"));
    crate::test_support::assert_no_json_keys(
        &value,
        &["manifest_sha256", "source_sha256", "payload_sha256", "qualifiers", "query_sql_text"],
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
