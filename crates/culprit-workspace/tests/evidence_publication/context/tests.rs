use crate::capture_fixtures::mssql_test_ext::{ActivityWaitFocusMssqlTestExt, ActivityWaitFocusResult};
use culprit_core::telemetry::NativeDataset;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    plan::{ActivityClient, DefinitionPayload, digest},
    time::SourceContinuity,
};
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
mod blocking;
mod compiler_admission;
mod maintenance_progress;
mod memory;
mod page_task_holders;
mod source_read;
use super::*;
use culprit_core::evidence::capture_context;
use culprit_model::wait_resources::ObservedWaitResource;
use culprit_model::wait_resources::WaitResourceKind;

use culprit_evidence::analytical::catalog::PhysicalCatalog;
use culprit_evidence::delivery::recovery::reopen;

fn published_observation(row: &culprit_evidence::analytical::schema::ProjectedRow) -> &serde_json::Value {
    row.get("SourceDescription").unwrap().get("observation").unwrap()
}

fn authenticated_focus_key(range: &culprit_core::evidence::CommittedRange) -> serde_json::Value {
    capture_context(range.manifest(), range.manifest_digest()).unwrap().optional.focus_key
}

fn focused_source() -> CollectionDescription {
    let roster = culprit_portable_roster::builtin_roster();
    let mut baseline = crate::capture_fixtures::activity::activity_evidence_cases().remove(0).0;
    baseline.target = culprit_model::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "private-target-db",
        "private-endpoint.invalid",
        1433,
        Some("private-native-guid".into()),
    )
    .into();
    let mut original = crate::capture_fixtures::activity::activity_observation(DefinitionPayload::sql_with_grammar(
        "SELECT private_original_query FROM dbo.orders WHERE id=9264",
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
    ));
    original.database = Some("private-target-db".into());
    original.client = Some(ActivityClient {
        application: Some("private-client-app".into()),
        user: Some("private-client-user".into()),
        host: Some("private-client-host".into()),
    });
    let resource = ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new("7:1:4144") };
    original.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![resource.clone()],
        native_type: Some("PAGELATCH_EX".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1)),
        owners: vec![],
        resources: None,
    });
    let snapshot = baseline.observation.activity().unwrap();
    let at = snapshot.at.clone();
    let epoch = snapshot.epoch.clone().unwrap();
    let capture = crate::capture_fixtures::fixture().0.capture;
    let row = ExportedRecord::new_in(
        &baseline,
        &capture,
        TelemetryRecord::from(original.clone()),
        roster.require(&baseline.target.engine()).unwrap(),
    )
    .unwrap();
    let parent = DiagnosticEvidenceRef::from_export(&baseline, &digest(b"original private manifest"), &row, 0).unwrap();
    let focus = ActivityWaitFocus {
        participant: ActivityRequestFocus {
            database_writable: None,
            partition: culprit_protocol::SourcePartition::Target,
            parent,
            target: baseline.target.clone(),
            source: baseline.source.clone(),
            epoch,
            original_observed_at: at,
            statement_identity: original.statement_identity.clone(),
            original,
        },
        resource,
    };
    let result = ActivityWaitFocusResult {
        focus,
        observed_from: "2020-01-01T12:00:01Z".into(),
        observed_until: "2020-01-01T12:00:02Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::Missing,
        wait: PageWaitRelation::Unqualified,
        waiters: None,
    };
    assert!(result.is_valid());
    CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: baseline.target,
        source: culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: result.observed_from.clone(),
                observed_until: result.observed_until.clone(),
                records: 0,
                sources: vec![StateSourceCoverage::observed(
                    culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id.into(),
                    0,
                    false,
                )],
            },
            crate::capture_fixtures::MssqlFact::FocusedPageWaitScope { result: Box::new(result) },
        ),
    }
}

#[tokio::test]
async fn public_focus_context_keeps_exact_work_identity_without_private_target_or_original_payload() {
    let catalog = PhysicalCatalog::<culprit_evidence::analytical::test_support::JsonProjection>::new().unwrap();
    let source = focused_source();
    let recovery =
        crate::capture_fixtures::Recovery::capture("fixture:test", catalog.digest(), source.clone(), vec![], 240_000);
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let published = culprit_evidence::analytical::publication::input(&catalog, &range).unwrap();
    let public = published_observation(&published);
    assert_eq!(public["kind"], "focused-page-wait-context");
    assert!(
        serde_json::from_value::<SourceObservation>(public.clone()).is_err(),
        "public projection is a separate declared shape"
    );
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::FocusedPageWaitScope {
                result,
                ..
            })),
        ..
    } = &source.observation
    else {
        panic!()
    };
    assert_eq!(public["data"]["result"]["focus"]["key"], result.focus.key().unwrap());
    assert_eq!(
        public["data"]["result"]["focus"]["parent"],
        serde_json::to_value(&result.focus.participant().parent).unwrap()
    );
    assert_eq!(
        public["data"]["result"]["focus"]["statement_identity"],
        serde_json::to_value(&result.focus.participant().statement_identity).unwrap()
    );
    assert_eq!(public["data"]["result"]["request"], "missing");
    assert_eq!(published.get("RangeKind").unwrap(), "focused");
    assert_eq!(authenticated_focus_key(&range), result.focus.key().unwrap());
    let json = serde_json::to_string(&published).unwrap();
    for canary in [
        "private-target-db",
        "private-endpoint.invalid",
        "private-native-guid",
        "private-client",
        "private_original_query",
    ] {
        assert!(!json.contains(canary), "{canary}");
    }
    assert!(public["data"]["result"]["focus"].get("target").is_none());
    assert!(public["data"]["result"]["focus"].get("original").is_none());
}

#[test]
fn current_work_coverage_exposes_the_observed_outcome_without_republishing_the_request() {
    use crate::capture_fixtures::current_request_work::{
        clickhouse_current_request_work_evidence, current_request_work_evidence_cases,
    };
    for (source, _) in
        current_request_work_evidence_cases().into_iter().chain([clickhouse_current_request_work_evidence()])
    {
        let (snapshot, result) = source.observation.current_request_work_result().unwrap();
        let focus_key = result.focus.as_deref().map(|focus| focus.key().unwrap());
        let published = observation(&source).unwrap();
        assert_eq!(
            published,
            serde_json::json!({
                "kind":"current-request-work-context",
                "data":{
                    "snapshot":snapshot,
                    "focus_key":focus_key,
                    "database_writable":result.database_writable,
                    "binding":result.binding,
                    "membership":result.membership,
                },
            })
        );
        let serialized = published.to_string();
        for private in [
            "private-current-work-client",
            "private-current-work-login",
            "private-current-work-sql",
            "private_current_column_",
        ] {
            assert!(!serialized.contains(private), "{private}");
        }
    }
}

#[test]
fn diagnostic_analysis_time_remains_typed_context_and_never_becomes_a_native_observation_clock() {
    let (mut manifest, _) = crate::capture_fixtures::fixture();
    let parent = DiagnosticCaptureRef {
        capture: manifest.capture.clone(),
        manifest_sha256: digest(b"native manifest").into(),
        source_scope_id: manifest.source.captured_range().unwrap().scope_id,
    };
    let description = DiagnosticCaptureDescription {
        refusals: Default::default(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        parent,
        step_id: digest(b"step"),
        analyzed_at: culprit_model::UtcInstant::parse("2020-01-01T12:30:00Z").unwrap(),
        records: 0,
        checkpoint_records: 1,
        scope_bindings: Default::default(),
    };
    assert!(description.is_valid());
    manifest.source.observation = SourceObservation::Diagnostics(description.clone());
    let public = observation(&manifest.source).unwrap();
    assert_eq!(public["kind"], "diagnostic-context");
    let mut expected = serde_json::to_value(&description).unwrap();
    expected.as_object_mut().unwrap().remove("scope_bindings");
    expected["scope_keys"] = serde_json::json!([]);
    assert_eq!(public["data"], expected);
    // Context projection is pure; no native records or committed range are manufactured for this test.
    let context = capture_context(&manifest, &digest(b"recovery manifest")).unwrap();
    assert_eq!(context.range_kind, "focused");
    assert_eq!(context.optional.diagnostic, expected);
    for field in ["observed_at", "observed_from", "observed_until", "interval_from", "interval_until"] {
        assert!(serde_json::to_value(&context).unwrap().get(field).is_none(), "{field}");
    }
}

#[test]
fn automatic_lineage_preserves_approval_identity_without_its_private_scope_or_sql() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut source = focused_source();
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::FocusedPageWaitScope {
                result,
                ..
            })),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    let mut intent = crate::capture_fixtures::investigations::investigation_fixture().intent;
    intent.focus = result.focus.clone().into_diagnostic_focus();
    let RecipeCostScope::Activity(scope) = &mut intent.qualification.measured_mut().unwrap().scope else { panic!() };
    scope.target = intent.focus.target().clone();
    scope.source = intent.focus.activity_participant().unwrap().source.clone();
    scope.native_epoch = Some(intent.focus.activity_participant().unwrap().epoch.clone());
    intent.qualification.measured_mut().unwrap().read_metrics.templates[0].statement =
        DefinitionPayload::sql_with_grammar(
            "SELECT private_qualification_query FROM private_cost_observer WHERE label='private-client'",
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
        );
    intent.qualification.measured_mut().unwrap().read_metrics.native_session_work =
        crate::capture_fixtures::source_overhead::native_source_overhead_read_metrics().native_session_work;
    assert!(intent.is_valid());
    let original = serde_json::to_vec(&intent).unwrap();
    let owner = DiagnosticInvestigationLineage::from_intent(&intent).unwrap();
    let mut manifest = crate::capture_fixtures::fixture().0;
    manifest.source = source.clone();
    manifest.investigation = Some(owner);
    let public = capture_context(&manifest, &digest(b"owner recovery manifest")).unwrap();
    let lineage = &public.optional.investigation;
    assert_eq!(lineage["intent_key"], intent.key().unwrap());
    assert_eq!(lineage["recipe_id"], intent.qualification.recipe_id());
    assert_eq!(lineage["admission"]["qualification_key"], intent.qualification.key().unwrap());
    assert_eq!(
        lineage["admission"]["cost_evidence"],
        serde_json::to_value(&intent.qualification.measured().unwrap().evidence).unwrap()
    );
    assert_eq!(lineage["budget"], serde_json::to_value(intent.qualification.budget()).unwrap());
    for omitted in ["scope", "target", "qualification", "read_metrics"] {
        assert!(lineage.get(omitted).is_none(), "{omitted}");
    }
    let json = serde_json::to_string(&public).unwrap();
    for canary in [
        "private-target-db",
        "private-endpoint.invalid",
        "private-native-guid",
        "private-client",
        "private_original_query",
        "private_qualification_query",
        "native-cost-reader-db-canary",
        "native-cost-reader-host-canary.invalid",
        "native-cost-reader-machine-canary",
        "native-cost-reader-instance-canary",
        "native-cost-reader-process-canary",
        "2020-01-01T11:30:00.0030000",
    ] {
        assert!(!json.contains(canary), "{canary}");
    }
    assert!(!json.contains("native_session_work"));
    assert_eq!(
        serde_json::to_vec(&intent).unwrap(),
        original,
        "public lineage cannot mask or re-sign canonical authorization"
    );
}

#[tokio::test]
async fn native_source_work_publication_and_capture_context_never_embed_private_reader_authority() {
    let catalog = PhysicalCatalog::<culprit_evidence::analytical::test_support::JsonProjection>::new().unwrap();
    let (source, rows) = crate::capture_fixtures::observations::memory_failure_evidence();
    let mut recovery =
        crate::capture_fixtures::Recovery::capture("fixture:test", catalog.digest(), source, rows, 240_001);
    let metrics = crate::capture_fixtures::source_overhead::native_source_overhead_read_metrics();
    recovery.manifest.source_queries = crate::capture_fixtures::source_overhead::SOURCE_OVERHEAD_QUERY_COUNT;
    recovery.manifest.read_metrics = Some(metrics.clone());
    recovery.manifest.validate().unwrap();
    let original = serde_json::to_vec(&recovery.manifest).unwrap();
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let published = culprit_evidence::analytical::publication::input(&catalog, &range).unwrap();
    let summary = published.get("ReadMetrics").unwrap();
    crate::capture_fixtures::source_overhead::assert_native_source_overhead_summary(summary, &metrics);
    assert_eq!(
        published.get("SourceQueries").unwrap(),
        &serde_json::json!(crate::capture_fixtures::source_overhead::SOURCE_OVERHEAD_QUERY_COUNT)
    );
    assert_eq!(summary, &serde_json::to_value(metrics.summary(Some(&recovery.manifest.source)).unwrap()).unwrap());
    let columns = culprit_evidence::analytical::schema::control::PublishedRange::FIELDS;
    assert_eq!(
        columns.iter().filter(|column| column.value(&published).unwrap() == summary).count(),
        1,
        "one public numeric projection"
    );
    assert!(published.get("SourceDescription").unwrap().get("read_metrics").is_none());
    assert!(published.get("InvestigationContext").unwrap().get("read_metrics").is_none());
    assert_eq!(
        serde_json::to_vec(&recovery.manifest).unwrap(),
        original,
        "the native proof and manifest digest remain immutable"
    );
    assert!(String::from_utf8(original).unwrap().contains("native-cost-reader-process-canary"));
}

#[test]
fn a_publication_says_whether_reads_under_its_name_are_certainly_of_one_database() {
    use crate::capture_fixtures::{managed_instance_resources::managed_instance_resource_evidence, window::case};
    let identified = |(source, rows)| {
        let recovery = crate::capture_fixtures::Recovery::capture("fixture", &digest(b"schema"), source, rows, 2);
        capture_context(&recovery.manifest, &digest(b"manifest")).unwrap().optional.database_identified
    };
    assert_eq!(identified(case(6, Some("epoch"))), true);
    assert_eq!(identified(case(6, None)), false);
    assert!(identified(managed_instance_resource_evidence()).is_null(), "an instance isn't a database");
}

#[test]
fn managed_instance_history_publication_keeps_native_availability_without_current_reader_authority() {
    let (source, rows) = crate::capture_fixtures::managed_instance_resources::managed_instance_resource_evidence();
    let public = observation(&source).unwrap();
    assert_eq!(public["kind"], "mssql-managed-instance-resources");
    assert_eq!(public["data"]["native_engine_edition"], 8);
    assert_eq!(public["data"]["layout"]["hardware_generation"], "unsupported");
    let encoded = serde_json::to_string(&public).unwrap();
    for private in ["current_reader", "private-current-machine", "private-current-instance", "private-current-process"]
    {
        assert!(!encoded.contains(private), "{private}");
    }
    let recovery = crate::capture_fixtures::Recovery::capture("fixture:mi", &digest(b"mi schema"), source, rows, 2);
    let context = capture_context(&recovery.manifest, &digest(b"mi original manifest")).unwrap();
    assert_eq!(context.optional.observed_at, "2020-01-01T06:10:00Z");
    assert_eq!(context.optional.interval_from, "2020-01-01T06:00:00.000000000Z");
}
