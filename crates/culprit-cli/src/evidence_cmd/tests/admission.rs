use super::*;
use crate::test_support::disclosure_probe;
use culprit_admission::recovery_config::{RecoveryConfig, RecoveryOptions};
use culprit_auth::CredentialProfile;
use culprit_check_kit::presentation::retained_failures::retained_failures;
use culprit_model::{
    advice_sql::for_any_reader,
    coverage::StateSourceCoverage,
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    plan::{DefinitionPayload, digest},
    workload::StatementOrigin,
};
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef};

use culprit_core::telemetry::*;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_model::Roster;
use culprit_workspace::evidence::{EvidenceRecoveryProvider, EvidenceStoreConfig, EvidenceStoreProvider};
use culprit_workspace::fixture_admission::ReadOnlyFixture;
use culprit_workspace::presentation::native;
use std::sync::Arc;

mod hidden_values;

struct Recovery(Arc<dyn ObjectReadTransport>);
impl EvidenceRecoveryProvider for Recovery {
    fn name(&self) -> &str {
        "fixture-recovery"
    }

    fn configure(
        &self,
        _: &serde_json::Value,
        _: &str,
        _: &dyn culprit_auth::CredentialResolver,
    ) -> Result<Arc<dyn ObjectReadTransport>> {
        Ok(self.0.clone())
    }
}

struct Store(Arc<dyn AnalyticalReadStore>);
impl EvidenceStoreProvider for Store {
    fn name(&self) -> &str {
        "fixture-store"
    }

    fn configure(
        &self,
        _: &serde_json::Value,
        _: &str,
        _: &dyn culprit_auth::CredentialResolver,
    ) -> Result<Arc<dyn AnalyticalReadStore>> {
        Ok(self.0.clone())
    }
}

fn service(fixture: &ReadOnlyFixture, roster: Roster) -> EvidenceService {
    EvidenceRuntime::empty(Arc::new(roster), culprit_workspace::evidence::BuiltinWarehouseReplay::default())
        .with_recovery_provider(Arc::new(Recovery(fixture.transport())))
        .unwrap()
        .with_evidence_store_provider(Arc::new(Store(fixture.store.clone())))
        .unwrap()
        .evidence(&EvidenceConfig {
            pipeline: "pipeline".into(),
            shard: fixture.contract.shard().into(),
            credentials: ["archive", "warehouse"]
                .into_iter()
                .map(|name| {
                    (
                        name.into(),
                        CredentialProfile::password_environment("reader", "CULPRIT_TEST_UNUSED_ARCHIVE_PASSWORD"),
                    )
                })
                .collect(),
            recovery: RecoveryConfig {
                provider: "fixture-recovery".into(),
                options: RecoveryOptions::new(),
                credential: "archive".into(),
            },
            warehouse: EvidenceStoreConfig {
                provider: "fixture-store".into(),
                options: serde_json::json!({}),
                credential: "warehouse".into(),
            },
        })
        .unwrap()
}

async fn analyze(
    fixture: &ReadOnlyFixture,
    service: &EvidenceService,
    mode: &str,
    format: Format,
    output: &mut Vec<u8>,
) -> Result<u8> {
    let mut args = analyze_args(mode, &["--with-recovery-payloads"]);
    args.common.range = fixture.manifest.range_id.clone();
    let selection::EvidenceSelection { common, plan } =
        selection::EvidenceSelection::from_command(EvidenceCommand::Analyze(args))?;
    let request = common.request(plan.families.clone(), format)?;
    let captures = read_captures(service, &request, &plan.companions, &CancellationToken::new()).await?;
    let mut output = EvidenceOutput { format, limit: common.max_output_bytes, writer: output };
    present_captures(service, &plan, captures, &mut output)
}

#[tokio::test]
async fn admitted_derived_advice_is_text_only_at_the_bounded_output_boundary() {
    let (source, mut diagnosis) = culprit_workspace::fixture_admission::recorded::derived_diagnosis_output();
    let engine = source.target.engine();
    let mut builder = culprit_model::AdviceSql::builder();
    builder.identifier("order details", culprit_model::AdviceIdentifierQuote::Strict);
    let advice = builder.build();
    let finding = &mut diagnosis.findings[0];
    finding.advice_engine = Some(engine.clone());
    finding.finding.fix = Some(culprit_model::Fix {
        summary: "Review the original".into(),
        sql: Some(advice.clone().into()),
        cost: None,
    });
    let fixture = ReadOnlyFixture::capture(source, diagnosis.into_records().collect()).await;
    let full = service(&fixture, culprit_portable_roster::builtin_roster());
    let owner = full.roster().require(&engine).unwrap();
    let expected = culprit_model::AdvicePresentation::redacted_for(owner).present_advice(&advice).unwrap();
    let plan = ReadPlan {
        families: vec![EvidenceFamily::DerivedFindings],
        analysis: None,
        population: None,
        companions: Default::default(),
    };
    let request = EvidenceRequest {
        range_id: fixture.manifest.range_id.clone(),
        families: plan.families.clone(),
        budget: EvidenceReadBudget::default(),
    };
    let cancellation = CancellationToken::new();
    let read = || read_captures(&full, &request, &plan.companions, &cancellation);
    let inputs = read().await.unwrap();
    let original = serde_json::to_value(&inputs.capture).unwrap();
    assert_eq!(original.pointer("/records/0/row/record/data/advice_engine"), Some(&serde_json::json!(engine)));
    let sql = "/records/0/row/record/data/finding/fix/sql";
    assert!(original.pointer(sql).unwrap()["parts"].is_array());
    let mut displayed = Vec::new();
    let mut output =
        EvidenceOutput { format: Format::Json, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut displayed };
    assert_eq!(present_captures(&full, &plan, inputs, &mut output).unwrap(), 0);
    let published: serde_json::Value = serde_json::from_slice(&displayed).unwrap();
    assert_eq!(published.pointer(sql).unwrap(), &serde_json::Value::String(expected));
    assert_eq!(serde_json::to_value(&read().await.unwrap().capture).unwrap(), original);

    let excluded = service(&fixture, culprit_portable_roster::builtin_subset(&[]).unwrap());
    for (selected, limit) in [(&excluded, bounded_output::DEFAULT_JSON_BYTES), (&full, displayed.len() - 1)] {
        let mut bytes = Vec::new();
        let mut output = EvidenceOutput { format: Format::Json, limit, writer: &mut bytes };
        assert!(present_captures(selected, &plan, read().await.unwrap(), &mut output).is_err());
        assert!(bytes.is_empty());
    }
}

const FOREIGN_PLAN: &str = r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":10}}}"#;

#[tokio::test]
async fn command_plan_replay_keeps_foreign_formats_unavailable_on_both_rosters() {
    // The writer strips Showplan under a PostgreSQL owner. The Plans codec seam tests that shape directly.
    // These captured MySQL bodies retain their authenticated text through the command's ordinary read path.
    let (source, mut query_rows) = culprit_workspace::fixture_admission::recorded::query_cohort_evidence(
        culprit_workspace::fixture_admission::cases::QueryCohortCase::PlanVariation,
    );
    assert_eq!(source.target.engine(), culprit_portable_roster::engine_ids::POSTGRES);
    for row in &mut query_rows {
        if let TelemetryRecord::PlanDefinition(plan) = row {
            plan.plan = culprit_plans::redact::plan_in(
                FOREIGN_PLAN,
                culprit_portable_roster::builtin_roster()
                    .require(&culprit_portable_roster::engine_ids::POSTGRES)
                    .unwrap()
                    .plan_policy(),
            );
        }
    }
    let query_fixture = ReadOnlyFixture::capture(source, query_rows).await;

    let (source, mut cached_rows) = culprit_workspace::fixture_admission::recorded::object_definition_evidence_cases()
        .into_iter()
        .find(|(source, _)| source.target.engine() == culprit_portable_roster::engine_ids::POSTGRES)
        .unwrap();
    let mut found = false;
    for row in &mut cached_rows {
        let TelemetryRecord::ObjectDefinition(definition) = row else { continue };
        let ObjectDefinitionFact::RetainedPlan(retained) = &mut definition.fact else { continue };
        retained.definition.plan = culprit_plans::redact::plan_in(
            FOREIGN_PLAN,
            culprit_portable_roster::builtin_roster()
                .require(&culprit_portable_roster::engine_ids::POSTGRES)
                .unwrap()
                .plan_policy(),
        );
        *definition = ObjectDefinitionRecord::new(definition.source.clone(), definition.fact.clone()).unwrap();
        found = true;
    }
    assert!(found);
    let cached_fixture = ReadOnlyFixture::capture(source, cached_rows).await;
    for (fixture, mode, reason) in
        [(&query_fixture, "queries", "plan-unavailable"), (&cached_fixture, "cached-plans", "unusable-plan")]
    {
        let full = service(fixture, culprit_portable_roster::builtin_roster());
        let narrow = service(
            fixture,
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
        );
        let mut expected = Vec::new();
        let mut actual = Vec::new();
        assert_eq!(analyze(fixture, &full, mode, Format::Json, &mut expected).await.unwrap(), 0);
        assert_eq!(analyze(fixture, &narrow, mode, Format::Json, &mut actual).await.unwrap(), 0);
        let expected: serde_json::Value = serde_json::from_slice(&expected).unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&actual).unwrap();
        let (actual, expected) = if mode == "queries" {
            (query_limitations(&actual), query_limitations(&expected))
        } else {
            (actual["report"]["entries"].clone(), expected["report"]["entries"].clone())
        };
        assert!(actual.to_string().contains(reason), "{mode}");
        assert_eq!(actual, expected, "{mode}");
    }
}

fn query_limitations(reply: &serde_json::Value) -> serde_json::Value {
    reply["analyses"].as_array().unwrap().iter().map(|analysis| analysis["limitations"].clone()).collect()
}

#[tokio::test]
async fn command_refuses_an_excluded_wait_capture_and_an_excluded_empty_plan_capture() {
    let (source, rows) = culprit_workspace::fixture_admission::recorded::wait_counter_evidence(
        culprit_workspace::fixture_admission::cases::WaitCounterCase::Exact,
    );
    let waits = ReadOnlyFixture::capture(source, rows).await;
    let (mut source, _) = culprit_workspace::fixture_admission::recorded::object_definition_retained_input_evidence();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("expected snapshot") };
    snapshot.records = 0;
    snapshot.sources = vec![StateSourceCoverage::observed(source.source.clone(), 0, true)];
    let cached = ReadOnlyFixture::capture(source, vec![]).await;

    for (mode, fixture) in [("wait-counters", &waits), ("cached-plans", &cached)] {
        let mut output = Vec::new();
        let scoped = service(
            fixture,
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
        );
        let refused = analyze(fixture, &scoped, mode, Format::Json, &mut output).await.unwrap_err();
        let expected = scoped.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err();
        assert_eq!((refused.code, refused.message, refused.hint), (expected.code, expected.message, expected.hint));
        assert!(output.is_empty());

        let full = service(fixture, culprit_portable_roster::builtin_roster());
        for format in [Format::Json, Format::Text] {
            let mut output = Vec::new();
            assert_eq!(analyze(fixture, &full, mode, format, &mut output).await.unwrap(), 0);
            let mut args = analyze_args(mode, &["--with-recovery-payloads"]);
            args.common.range = fixture.manifest.range_id.clone();
            let request = args.common.request(args.analysis.families(), format).unwrap();
            let capture = full.read(&request, &CancellationToken::new()).await.unwrap();
            let mut expected = Vec::new();
            let mut saved = EvidenceOutput { format, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut expected };
            if mode == "wait-counters" {
                let analysis = culprit_workspace::collected_resources::wait_counters(&capture).unwrap();
                assert!(!analysis.report.entries.is_empty());
                if format == Format::Json {
                    let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
                    assert_eq!(json["context"]["collected_from"], analysis.context.collected_from);
                    assert_eq!(json["context"]["collected_until"], analysis.context.collected_until);
                    let original = analysis.context.source.observation.snapshot().unwrap();
                    assert_eq!(json["context"]["native_read_bounds"]["from"], original.observed_from);
                    assert_eq!(json["context"]["native_read_bounds"]["until"], original.observed_until);
                    assert!(json["context"]["native_history_window"].is_null());
                    assert_eq!(json["report"]["native_rows"], analysis.report.native_rows);
                    assert_eq!(
                        json["report"]["entries"][0]["waiting_tasks_count"],
                        analysis.report.entries[0].observation.waiting_tasks_count.to_string()
                    );
                    for key in ["capture_manifest_sha256", "recovery_manifest_sha256", "native_payload_sha256"] {
                        assert!(!json.to_string().contains(key), "{json}");
                    }
                    continue;
                }
                saved
                    .for_source(full.roster(), capture.source())
                    .emit(&analysis, || native::wait_counters(&analysis.report))
                    .unwrap();
            } else {
                let analysis =
                    culprit_workspace::collected_resources::cached_plans_in(&capture, full.roster()).unwrap();
                assert!(analysis.report.entries.is_empty());
                saved
                    .for_source(full.roster(), capture.source())
                    .emit(&analysis, || native::cached_plans(&analysis.report))
                    .unwrap();
            }
            assert_eq!(output, expected);
        }
    }
}

#[tokio::test]
async fn command_does_not_disclose_an_owner_for_a_missing_original() {
    let (source, rows) = culprit_workspace::fixture_admission::recorded::wait_counter_evidence(
        culprit_workspace::fixture_admission::cases::WaitCounterCase::Exact,
    );
    let fixture = ReadOnlyFixture::capture(source, rows).await;
    let request = EvidenceRequest {
        range_id: digest(b"absent archival wait capture"),
        families: vec![EvidenceFamily::WaitCounterSamples],
        budget: EvidenceReadBudget::default(),
    };
    let token = CancellationToken::new();
    let mut previous = None;
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    ] {
        let scoped = service(&fixture, roster);
        let Err(refusal) = read_captures(&scoped, &request, &Default::default(), &token).await else {
            panic!("missing original must fail archive selection");
        };
        let observed = (refusal.code, refusal.detail, refusal.message, refusal.hint);
        if let Some(expected) = &previous {
            assert_eq!(&observed, expected);
        }
        previous = Some(observed);
    }
}

#[tokio::test]
async fn compiler_selectors_refuse_duplicate_ranges_before_the_archive_opens() {
    let range = digest(b"archive row");
    let mut args = analyze_args("compilation", &["--compilation-baseline", &range]);
    args.common.range = range;
    args.common.config = std::env::temp_dir().join("archive-config-must-not-open.json");
    let refusal = run(
        EvidenceCommand::Analyze(args),
        &Out::new(Format::Json),
        Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap()),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
}

#[tokio::test]
async fn metadata_only_source_overhead_refuses_before_emitting() {
    let (source, rows) = culprit_workspace::fixture_admission::recorded::task_space_evidence_cases().remove(0);
    let fixture = ReadOnlyFixture::capture(source, rows).await;
    let admitted = service(&fixture, culprit_portable_roster::builtin_roster());
    let token = CancellationToken::new();
    let mut session = admitted.session(EvidenceReadBudget::default(), &token).unwrap();
    let metadata = session.read_metadata(&fixture.manifest.range_id).await.unwrap();
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let mut output = Vec::new();
    let mut sink =
        EvidenceOutput { format: Format::Json, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut output };
    let error = present_source_overhead(&metadata, &narrow, &mut sink).unwrap_err();
    let expected = narrow.require(&metadata.source().target.engine()).unwrap_err();
    assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
    assert!(output.is_empty());
    let mut sink =
        EvidenceOutput { format: Format::Json, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut output };
    assert_eq!(present_source_overhead(&metadata, admitted.roster(), &mut sink).unwrap(), 0);
    assert!(!output.is_empty());
}

#[tokio::test]
async fn command_admits_retained_history_and_resources_before_output() {
    let cases = [
        ("incident-history", culprit_workspace::fixture_admission::recorded::diagnostic_original()),
        ("session-memory", culprit_workspace::fixture_admission::recorded::session_memory_original()),
        ("page-waits", culprit_workspace::fixture_admission::recorded::page_wait_evidence_cases().remove(0)),
        ("task-space", culprit_workspace::fixture_admission::recorded::task_space_evidence_cases().remove(0)),
        ("jobs", culprit_workspace::fixture_admission::recorded::jobs_original()),
        ("replication", culprit_workspace::fixture_admission::recorded::replication_original()),
    ];
    for (mode, (source, rows)) in cases {
        let owner = source.target.engine();
        let fixture = ReadOnlyFixture::capture(source, rows).await;
        let full = service(&fixture, culprit_portable_roster::builtin_roster());
        let restricted = service(&fixture, culprit_portable_roster::builtin_subset(&[]).unwrap());
        let mut output = Vec::new();
        let expected = restricted.roster().require(&owner).unwrap_err();
        let error = analyze(&fixture, &restricted, mode, Format::Json, &mut output).await.unwrap_err();
        assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap(), "{mode}");
        assert!(output.is_empty(), "{mode}");
        let status = analyze(&fixture, &full, mode, Format::Json, &mut output).await.unwrap();
        assert!(status == 0 || status == 2, "{mode}");
        assert!(!output.is_empty(), "{mode}");
    }
}

/// This mode puts its JSON together first, and the command opens the scope of a reader only when it writes. The digests of
/// the originals have to be withheld before that.
#[tokio::test]
async fn json_that_is_put_together_before_it_is_written_has_no_digest_of_an_original() {
    let (source, rows) = culprit_workspace::fixture_admission::recorded::jobs_original();
    let fixture = ReadOnlyFixture::capture(source, rows).await;
    let full = service(&fixture, culprit_portable_roster::builtin_roster());
    let mut args = analyze_args("jobs", &["--with-recovery-payloads"]);
    args.common.range = fixture.manifest.range_id.clone();
    let request = args.common.request(args.analysis.families(), Format::Json).unwrap();
    let capture = full.read(&request, &CancellationToken::new()).await.unwrap();
    let originals = disclosure_probe::OriginalDigests::default().withheld_in(&capture);
    assert!(!originals.is_empty());

    let mut output = Vec::new();
    analyze(&fixture, &full, "jobs", Format::Json, &mut output).await.unwrap();
    let written = String::from_utf8(output).unwrap();
    assert_eq!(originals.shown_in(&written), None);
    let written: serde_json::Value = serde_json::from_str(&written).unwrap();
    for digest in ["capture_manifest_sha256", "recovery_manifest_sha256"] {
        assert_eq!(written["context"][digest], "withheld", "the answer has a place for it");
    }
}

#[tokio::test]
async fn raw_and_saved_resource_routes_admit_the_selected_original_before_output() {
    let (source, rows) = culprit_workspace::fixture_admission::recorded::storage_evidence(
        culprit_workspace::fixture_admission::cases::StorageCase::Exact,
    );
    let owner = source.target.engine();
    let fixture = ReadOnlyFixture::capture(source, rows).await;
    let storage = Analysis::Report(culprit_workspace::evidence::ArchivedReport {
        name: "storage",
        family: EvidenceFamily::OperationalSamples,
        primary: None,
    });
    for (analysis, format) in [(None, Format::Text), (Some(storage), Format::Json)] {
        let plan = ReadPlan {
            families: vec![EvidenceFamily::OperationalSamples],
            analysis,
            population: None,
            companions: Default::default(),
        };
        let mut request = EvidenceRequest {
            range_id: fixture.manifest.range_id.clone(),
            families: plan.families.clone(),
            budget: EvidenceReadBudget::default(),
        };
        let token = CancellationToken::new();
        let roster = culprit_portable_roster::builtin_subset(&[]).unwrap();
        let expected = roster.require(&owner).unwrap_err();
        let excluded = service(&fixture, roster);
        let admitted =
            service(&fixture, culprit_portable_roster::builtin_subset(std::slice::from_ref(&owner)).unwrap());
        let mut text = Vec::new();
        let inputs = read_captures(&excluded, &request, &plan.companions, &token).await.unwrap();
        let mut output = EvidenceOutput { format, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut text };
        let error = present_captures(&excluded, &plan, inputs, &mut output).unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
        assert!(text.is_empty());
        let inputs = read_captures(&admitted, &request, &plan.companions, &token).await.unwrap();
        let mut output = EvidenceOutput { format, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut text };
        assert_eq!(present_captures(&admitted, &plan, inputs, &mut output).unwrap(), 0);
        assert!(!text.is_empty());
        request.range_id = digest(b"uncommitted-order-storage");
        let error = read_captures(&excluded, &request, &plan.companions, &token).await.err().unwrap();
        assert_eq!(error.detail, DeliveryProblem::NotReady.error().detail);
    }
}

#[tokio::test]
async fn memory_failures_qualifies_the_native_dataset_before_admission() {
    let (source, rows) = culprit_workspace::fixture_admission::recorded::native_failure_evidence_cases()
        .into_iter()
        .find(|(source, _)| source.target.engine() == culprit_portable_roster::engine_ids::MSSQL)
        .unwrap();
    let wrong = ReadOnlyFixture::capture(source, rows).await;
    let (source, rows) = culprit_workspace::fixture_admission::recorded::memory_failure_evidence();
    let matching = ReadOnlyFixture::capture(source, rows).await;
    let restricted =
        || culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    for (fixture, roster, expected) in [
        (&wrong, culprit_portable_roster::builtin_roster(), DeliveryProblem::UnsupportedSchema.error()),
        (&wrong, restricted(), DeliveryProblem::UnsupportedSchema.error()),
        (&matching, restricted(), restricted().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err()),
    ] {
        let scoped = service(fixture, roster);
        let mut output = Vec::new();
        let error = analyze(fixture, &scoped, "memory-failures", Format::Json, &mut output).await.unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
        assert!(output.is_empty());
    }
    let scoped = service(
        &matching,
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap(),
    );
    let mut output = Vec::new();
    assert_eq!(analyze(&matching, &scoped, "memory-failures", Format::Json, &mut output).await.unwrap(), 0);
    assert!(!output.is_empty());
}

#[tokio::test]
async fn page_wait_companion_with_an_exact_receipt_must_match_the_native_scope_first() {
    let (parent, records) = culprit_workspace::fixture_admission::recorded::replica_activity_original();
    let fixture =
        ReadOnlyFixture::capture_at(parent.clone(), records, 770_021, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z")
            .await;
    let reference = DiagnosticCaptureRef {
        capture: fixture.manifest.capture.clone(),
        manifest_sha256: fixture.manifest.capture_manifest_sha256.clone().into(),
        source_scope_id: parent.captured_range().unwrap().scope_id,
    };
    let bounds = parent.observation.activity().unwrap();
    for wrong_scope in [true, false] {
        // A task point is partial even with zero rows. The acquired frame is its separate companion.
        let (mut page, rows) = culprit_workspace::fixture_admission::recorded::page_wait_evidence_cases()
            .into_iter()
            .find(|(source, rows)| {
                rows.is_empty()
                    && source.observation.snapshot().unwrap().sources[0].state
                        == culprit_model::coverage::SourceState::Partial
            })
            .unwrap();
        page.target = parent.target.clone();
        page.partition = parent.partition.clone();
        if wrong_scope {
            let CollectionTarget::Database(target) = &mut page.target else { panic!("database read") };
            target.database = "warehouse".into();
        }
        type MssqlFact =
            culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, culprit_core::Observation>;
        let SourceObservation::Snapshot {
            snapshot,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(MssqlFact::PageWaitTargetsScope {
                    database_writable,
                    original_activity,
                })),
            ..
        } = &mut page.observation
        else {
            panic!("native page read")
        };
        *database_writable = bounds.database_writable;
        *original_activity = Some(reference.clone());
        snapshot.observed_from = bounds.observed_until.clone();
        snapshot.observed_until = bounds.observed_until.clone();
        assert!(page.observation.covers_request());
        assert!(page.partition_is_consistent());
        let both = fixture.append(page, rows, 770_022, "2020-01-01T12:00:02Z", "2020-01-01T12:00:03Z").await;
        let mut plan = ReadPlan {
            families: vec![EvidenceFamily::OperationalSamples],
            analysis: culprit_workspace::evidence::archive_analysis_named("page-waits"),
            population: None,
            companions: culprit_workspace::evidence::capture::CompanionReadPlan {
                activity: Some(fixture.manifest.range_id.clone()),
                ..Default::default()
            },
        };
        let request = EvidenceRequest {
            range_id: both.manifest.range_id.clone(),
            families: plan.families.clone(),
            budget: EvidenceReadBudget::default(),
        };
        let token = CancellationToken::new();
        for excluded in [false, true] {
            let roster = if excluded {
                culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap()
            } else {
                culprit_portable_roster::builtin_roster()
            };
            let service = service(&both, roster);
            let inputs = read_captures(&service, &request, &plan.companions, &token).await.unwrap();
            let mut text = Vec::new();
            let mut output =
                EvidenceOutput { format: Format::Json, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut text };
            let result = present_captures(&service, &plan, inputs, &mut output);
            if wrong_scope || excluded {
                let expected = if wrong_scope {
                    CollectionStop::InvalidPage.error()
                } else {
                    service.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err()
                };
                assert_eq!(serde_json::to_value(result.unwrap_err()).unwrap(), serde_json::to_value(expected).unwrap());
                assert!(text.is_empty());
            } else {
                assert_eq!(result.unwrap(), 0);
                assert!(!text.is_empty());
            }
        }
        plan.companions.activity = Some(digest(b"uncommitted-order-activity"));
        let narrow = service(&both, culprit_portable_roster::builtin_subset(&[]).unwrap());
        let error = read_captures(&narrow, &request, &plan.companions, &token).await.err().unwrap();
        assert_eq!(error.detail, DeliveryProblem::NotReady.error().detail);
    }
}

#[tokio::test]
async fn blocking_command_keeps_the_focused_postgres_backend_context() {
    let (source, rows) = culprit_workspace::fixture_admission::recorded::blocking_evidence_with_backend_context();
    let fixture = ReadOnlyFixture::capture(source, rows).await;
    let full = service(&fixture, culprit_portable_roster::builtin_roster());
    let original = full
        .read(
            &EvidenceRequest {
                range_id: fixture.manifest.range_id.clone(),
                families: vec![EvidenceFamily::ActivityObservations],
                budget: EvidenceReadBudget::default(),
            },
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let saved =
        culprit_workspace::collected_resources::blocking_in(&original, &culprit_portable_roster::builtin_roster())
            .unwrap();
    assert_eq!(saved.report.observed_rows, 2);
    assert_eq!(saved.report.relationships.len(), 1);
    assert!(saved.report.blocking.is_some());
    let expected = for_any_reader(|| serde_json::to_value(&saved)).unwrap();
    for service in [
        full,
        service(
            &fixture,
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
        ),
    ] {
        let mut output = Vec::new();
        assert_eq!(analyze(&fixture, &service, "blocking", Format::Json, &mut output).await.unwrap(), 0);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&output).unwrap(), expected);
    }
}

#[tokio::test]
async fn malformed_focus_refuses_before_excluded_owner_on_retained_blocking() {
    let (source, mut rows) = culprit_workspace::fixture_admission::recorded::blocking_evidence(
        culprit_workspace::fixture_admission::cases::BlockingCase::Matched,
    );
    let TelemetryRecord::Activity(waiter) = &mut rows[0] else { panic!() };
    // Both rows remain exportable, but the complete frame retains a blocker disconnected from the focus.
    waiter.wait.as_mut().unwrap().owners.clear();
    let fixture = ReadOnlyFixture::capture(source, rows).await;
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    ] {
        let scoped = service(&fixture, roster);
        let mut output = Vec::new();
        let error = analyze(&fixture, &scoped, "blocking", Format::Json, &mut output).await.unwrap_err();
        let expected = CollectionStop::InvalidPage.error();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
        assert!(output.is_empty());
    }
}

#[tokio::test]
async fn compilation_checks_conflicting_original_sql_before_admission_and_baseline() {
    use culprit_core::facts::EngineFact;
    type MssqlFact =
        culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, culprit_core::Observation>;
    let fixture = culprit_workspace::fixture_admission::recorded::compilation_definition_evidence_cases().remove(0);
    let (definition_source, definition_rows) = fixture.definitions.unwrap();
    let mut conflicting = fixture.current.1.clone();
    let TelemetryRecord::Operational(observation) = &mut conflicting[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlQueryCompilation(native))) =
        &mut observation.body
    else {
        panic!()
    };
    native.statement = DefinitionPayload::sql_with_grammar(
        "SELECT status FROM dbo.orders OPTION(RECOMPILE)",
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    );
    native.origin = StatementOrigin::Application;
    let definitions = ReadOnlyFixture::capture_at(
        definition_source,
        definition_rows,
        812,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let conflict = ReadOnlyFixture::capture_at(
        fixture.current.0.clone(),
        conflicting,
        810,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let matched = ReadOnlyFixture::capture_at(
        fixture.current.0,
        fixture.current.1,
        811,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let (source, rows) = culprit_workspace::fixture_admission::recorded::task_space_evidence_cases().remove(0);
    let bad_baseline =
        ReadOnlyFixture::capture_at(source, rows, 813, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
    let token = CancellationToken::new();
    let read = async |fixture: &ReadOnlyFixture, families| {
        service(fixture, culprit_portable_roster::builtin_roster())
            .read(
                &EvidenceRequest {
                    range_id: fixture.manifest.range_id.clone(),
                    families,
                    budget: EvidenceReadBudget {
                        recovery_payloads: Some(RecoveryPayloadBudget::default()),
                        ..Default::default()
                    },
                },
                &token,
            )
            .await
            .unwrap()
    };
    #[derive(Clone, Copy)]
    enum Baseline {
        Absent,
        SelectedWrongDataset,
        Unrequested,
    }

    let present = async |current: &ReadOnlyFixture, baseline: Baseline, roster| {
        let scoped = service(current, roster);
        let mut options = vec!["--definitions-range", definitions.manifest.range_id.as_str()];
        if matches!(baseline, Baseline::SelectedWrongDataset) {
            options.extend(["--compilation-baseline", bad_baseline.manifest.range_id.as_str()]);
        }
        let mut args = analyze_args("compilation", &options);
        args.common.range = current.manifest.range_id.clone();
        let selection::EvidenceSelection { common, plan } =
            selection::EvidenceSelection::from_command(EvidenceCommand::Analyze(args)).unwrap();
        let captures = ReadCaptures {
            capture: read(current, plan.families.clone()).await,
            activity: None,
            baseline: match baseline {
                Baseline::Absent => None,
                Baseline::SelectedWrongDataset | Baseline::Unrequested => {
                    Some(read(&bad_baseline, vec![EvidenceFamily::OperationalSamples]).await)
                }
            },
            blocking: None,
            definitions: Some(read(&definitions, vec![EvidenceFamily::QueryDefinitions]).await),
        };
        let mut output = Vec::new();
        let mut sink = EvidenceOutput { format: Format::Json, limit: common.max_output_bytes, writer: &mut output };
        let error = present_captures(&scoped, &plan, captures, &mut sink).unwrap_err();
        assert!(output.is_empty());
        error
    };
    // Range selection is checked before interpreting originals. A selected baseline still has
    // to wait for the current statement and its definition to agree before its own rows are bound.
    let unrequested = present(&conflict, Baseline::Unrequested, culprit_portable_roster::builtin_roster()).await;
    let contract = DeliveryProblem::InvalidContract.error();
    assert_eq!(serde_json::to_vec(&unrequested).unwrap(), serde_json::to_vec(&contract).unwrap());
    let integrity = DeliveryProblem::Integrity.error();
    for baseline in [Baseline::Absent, Baseline::SelectedWrongDataset] {
        for roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
        ] {
            let error = present(&conflict, baseline, roster).await;
            assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&integrity).unwrap());
        }
    }
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let expected = narrow.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err();
    let error = present(&matched, Baseline::Absent, narrow).await;
    assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
}

#[tokio::test]
async fn command_admits_failures_compilation_and_maintenance_before_presentation() {
    let (source, records) = culprit_workspace::fixture_admission::recorded::native_failure_evidence_cases().remove(0);
    let failures = ReadOnlyFixture::capture(source, records).await;
    let compilation = culprit_workspace::fixture_admission::recorded::compilation_definition_evidence_cases().remove(0);
    let compilation = ReadOnlyFixture::capture(compilation.current.0, compilation.current.1).await;
    for (mode, fixture) in [("native-failures", &failures), ("compilation", &compilation)] {
        let original_engine = fixture.manifest.source.target.engine();
        let scoped = service(fixture, culprit_portable_roster::builtin_subset(&[]).unwrap());
        let expected = scoped.roster().require(&original_engine).unwrap_err();
        let mut output = Vec::new();
        let refusal = analyze(fixture, &scoped, mode, Format::Json, &mut output).await.unwrap_err();
        assert_eq!((refusal.code, refusal.message, refusal.hint), (expected.code, expected.message, expected.hint));
        assert!(output.is_empty());
        let full = service(fixture, culprit_portable_roster::builtin_roster());
        for format in [Format::Json, Format::Text] {
            let mut output = Vec::new();
            assert_eq!(analyze(fixture, &full, mode, format, &mut output).await.unwrap(), 0);
            let mut args = analyze_args(mode, &["--with-recovery-payloads"]);
            args.common.range = fixture.manifest.range_id.clone();
            let request = args.common.request(args.analysis.families(), format).unwrap();
            let original = full.read(&request, &CancellationToken::new()).await.unwrap();
            let mut expected = Vec::new();
            let mut saved = EvidenceOutput { format, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut expected };
            if mode == "native-failures" {
                let report = culprit_workspace::collected_resources::native_failures(&original).unwrap();
                saved
                    .for_source(full.roster(), original.source())
                    .emit(&report, || retained_failures(&report.report))
                    .unwrap();
            } else {
                use culprit_check_kit::own_reports::OwnReport;
                use culprit_model::disclosure::SqlDisclosure;
                use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
                use culprit_workspace::presentation::waits::wire;

                let report = culprit_workspace::collected_resources::engine_report_in(
                    &original,
                    &culprit_portable_roster::builtin_roster(),
                    culprit_core::EngineReportKind::Mssql(MssqlReportKind::QueryCompilation),
                )
                .unwrap();
                let culprit_core::EngineReport::Mssql(MssqlReport::QueryCompilation(compilation)) = &report.report
                else {
                    panic!("expected query compilation report")
                };
                let owner = full.roster().require(&original_engine).unwrap();
                let public = report.report.try_shown(SqlDisclosure::redacted(owner)).unwrap().only().unwrap();
                let projected = wire::collected_section(&report.context, public);
                assert_eq!(projected["context"]["range_id"], report.context.range_id);
                for private in ["source", "capture", "capture_manifest_sha256", "recovery_manifest_sha256", "records"] {
                    assert!(projected["context"].get(private).is_none());
                }
                let (entry, own) = (&projected["report"]["entries"][0], &compilation.entries[0]);
                assert_eq!(entry["observation_key"], own.observation_key);
                assert_eq!(entry["identity"]["qualifiers"]["query_hash"], own.identity.qualifiers["query_hash"]);
                saved
                    .for_source(full.roster(), original.source())
                    .emit(&projected, || {
                        let mut text = report.report.text().only().unwrap();
                        if let Some(snapshot) = report.context.source.observation.snapshot() {
                            text.push('\n');
                            text.push_str(&culprit_model::t!(
                                "evidence.cli.compilation.counter_bounds",
                                from = &snapshot.observed_from,
                                until = &snapshot.observed_until
                            ));
                        }
                        text
                    })
                    .unwrap();
            }
            assert_eq!(output, expected);
        }
    }

    let fixture = culprit_workspace::fixture_admission::recorded::maintenance_blocking_evidence(
        culprit_workspace::fixture_admission::cases::MaintenanceBlockingCase::Matched,
    );
    let maintenance = ReadOnlyFixture::capture_at(
        fixture.maintenance_source,
        fixture.maintenance_rows,
        801,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let blocking = ReadOnlyFixture::capture_at(
        fixture.blocking_source,
        fixture.blocking_rows,
        802,
        "2020-01-01T12:00:02Z",
        "2020-01-01T12:00:03Z",
    )
    .await;
    let mut args = analyze_args("maintenance-blocking", &["--blocking-range", &blocking.manifest.range_id]);
    args.common.range = maintenance.manifest.range_id.clone();
    let selection::EvidenceSelection { common, plan } =
        selection::EvidenceSelection::from_command(EvidenceCommand::Analyze(args)).unwrap();
    let token = CancellationToken::new();
    let full = service(&maintenance, culprit_portable_roster::builtin_roster());
    let blocker = service(&blocking, culprit_portable_roster::builtin_roster());
    for (format, roster) in [
        (Format::Text, culprit_portable_roster::builtin_roster()),
        (Format::Json, culprit_portable_roster::builtin_roster()),
        (Format::Json, culprit_portable_roster::builtin_subset(&[]).unwrap()),
    ] {
        let primary = full.read(&common.request(plan.families.clone(), format).unwrap(), &token).await.unwrap();
        let companion = blocker
            .read(
                &EvidenceRequest {
                    range_id: blocking.manifest.range_id.clone(),
                    families: vec![EvidenceFamily::ActivityObservations],
                    budget: EvidenceReadBudget::default(),
                },
                &token,
            )
            .await
            .unwrap();
        let expected = culprit_workspace::collected_resources::maintenance_blocking_in(
            &primary,
            &companion,
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
        let scoped = service(&maintenance, roster);
        let mut output = Vec::new();
        let mut sink = EvidenceOutput { format, limit: common.max_output_bytes, writer: &mut output };
        let rendered = present_captures(
            &scoped,
            &plan,
            ReadCaptures {
                capture: primary,
                blocking: Some(companion),
                baseline: None,
                definitions: None,
                activity: None,
            },
            &mut sink,
        );
        if scoped.roster().engines().next().is_none() {
            let error = rendered.unwrap_err();
            assert_eq!(error.hint.as_deref(), Some("postgres"));
            assert!(output.is_empty());
        } else {
            rendered.unwrap();
            let mut saved = Vec::new();
            EvidenceOutput { format, limit: common.max_output_bytes, writer: &mut saved }
                .for_source(full.roster(), &expected.maintenance_context.source)
                .emit(&expected, || native::maintenance_blocking(&expected.report))
                .unwrap();
            assert_eq!(output, saved);
        }
    }
}
