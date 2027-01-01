use super::*;
use culprit_core::telemetry::SourceCompletion;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_model::Error;
use culprit_model::{
    error_detail::{CollectionStop, OutboxProblem},
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity},
    plan::{DefinitionPayload, digest},
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey,
        RuntimeMetricUnit, StatementReferences,
    },
    time::{SourceContinuity, TelemetryInterval},
    workload::StatementOrigin,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, PlanDefinition, QueryDefinition};
use culprit_protocol::{
    CollectionBudget, DeliveryEntry, FleetCollectionEvent, OutboxCaptureState, OutboxLimits, QuarantineCounts,
    QuarantinedCapture, QueryHistoryDescription, QueryHistoryPopulationBinding, SourcePartition, SourceShutdown,
    TelemetryStream,
};
mod archive_groups;
mod attempts;
mod delivery_worker;
mod discard;
#[path = "../../../../../tests/support/disclosure.rs"]
mod disclosure_probe;
#[path = "../../../../../tests/support/disclosure_snapshot.rs"]
mod disclosure_snapshot;
pub(super) mod eviction;
mod informational;
mod inspection;
mod requests;
mod restored_diagnostics;
pub(in crate::collector) mod synthesis;

pub(super) fn request() -> CollectionRequest {
    CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: culprit_core::telemetry::CollectionSelection::QueryHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}
pub(in crate::collector) fn source() -> CollectionDescription {
    let mut database =
        culprit_model::DatabaseIdentity::server(engine_ids::MSSQL, "fixture", "fixture.invalid", 1433, None);
    database.incarnation = Some("native-fixture-guid".into());
    CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: database.into(),
        source: "query_store".into(),
        observation: culprit_core::telemetry::SourceObservation::QueryHistory(
            culprit_protocol::QueryHistoryDescription {
                recording: culprit_protocol::IntervalRecording::Throughout,
                query_ids: culprit_protocol::QueryIdGeneration::InTarget,
                acquisition_owner: None,
                population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
                population_catalog: None,
                waits: None,
                interval: TelemetryInterval {
                    native_id: "8".into(),
                    from: request().bounds().unwrap().0.to_rfc3339(),
                    until: request().bounds().unwrap().1.to_rfc3339(),
                },
                unlisted: vec![],
                dimensions: [("replica_group_id".into(), vec!["1".into()])].into(),
                native_properties: [
                    ("capture_mode".into(), "AUTO".into()),
                    ("waits_capture_enabled".into(), (true).to_string()),
                ]
                .into(),
            },
        ),
        continuity: SourceContinuity::Unverified,
    }
}
fn plan() -> NativePlanIdentity {
    NativePlanIdentity {
        plan_id: "7".into(),
        query: NativeQueryIdentity {
            query_id: "2".into(),
            qualifiers: [
                ("context_settings_id".into(), "3".into()),
                ("object_id".into(), "0".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2020-01-01T05:00:00Z".into()),
            ]
            .into(),
        },
        qualifiers: [
            ("plan_hash".into(), "FEDCBA9876543210".into()),
            ("initial_compile_at".into(), "2020-01-01T05:00:01Z".into()),
        ]
        .into(),
    }
}
pub(super) fn records(stream: TelemetryStream) -> Vec<TelemetryRecord> {
    let identity = plan();
    let source = source();
    match stream {
        TelemetryStream::DiagnosticCheckpoints => vec![],
        TelemetryStream::QueryRuntime => vec![TelemetryRecord::QueryRuntime(RuntimeMeasurement {
            key: NativeMeasurementKey {
                cohort: None,
                native: NativeIdentity::new("1")
                    .qualified("plan_id", identity.plan_id.clone())
                    .qualified("replica_group_id", "1")
                    .qualified("execution_type", "0".to_string()),
                references: StatementReferences {
                    query: Some(NativeDefinitionReference {
                        native: identity.query.native(),
                        definition_id: Some(identity.query.definition_id(&source).unwrap()),
                    }),
                    plan: Some(NativeDefinitionReference {
                        native: identity.native(),
                        definition_id: Some(identity.definition_id(&source).unwrap()),
                    }),
                },
            },
            executions: culprit_model::Counter::new(9_007_199_254_740_993),
            metrics: vec![
                RuntimeMetric {
                    minimum: Some(MeasurementValue::Real(1.0)),
                    maximum: Some(MeasurementValue::Real(3.0)),
                    standard_deviation: Some(1.0),
                    ..RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Microseconds, 2.0)
                },
                RuntimeMetric::average(RuntimeMetricKey::CpuTime, RuntimeMetricUnit::Microseconds, 1.0),
                RuntimeMetric::average(
                    RuntimeMetricKey::LogicalReads,
                    RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                    1.0,
                ),
                RuntimeMetric::average(
                    RuntimeMetricKey::PhysicalReads,
                    RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                    0.0,
                ),
            ],
            page_server_reads: None,
            is_forced: None,
            first_execution_at: Some("2020-01-01T06:01:00Z".into()),
            last_execution_at: Some("2020-01-01T06:59:00Z".into()),
        })],
        TelemetryStream::QueryWaits => vec![],
        TelemetryStream::QueryDefinitions => vec![TelemetryRecord::QueryDefinition(QueryDefinition {
            variant_family: None,
            origin: culprit_model::workload::StatementOrigin::Unknown,
            monitoring_template_id: None,
            id: identity.query.definition_id(&source).unwrap(),
            identity: identity.query,
            context: Default::default(),
            context_available: true,
            source_text_bytes: Some("100".into()),
            sql: DefinitionPayload::sql_with_grammar(
                "SELECT N'private-value'",
                culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL])
                    .unwrap()
                    .require(&engine_ids::MSSQL)
                    .unwrap()
                    .grammar(),
            ),
        })],
        TelemetryStream::DerivedIncidents
        | TelemetryStream::DerivedFindings
        | TelemetryStream::DerivedChanges
        | TelemetryStream::CollectorConnections
        | TelemetryStream::DeadlockEvents
        | TelemetryStream::OperationalSamples
        | TelemetryStream::WaitCounterSamples
        | TelemetryStream::ReplicationSamples
        | TelemetryStream::SettingObservations
        | TelemetryStream::TuningObservations
        | TelemetryStream::ObjectDefinitions
        | TelemetryStream::ResourceSamples
        | TelemetryStream::ActivityObservations => panic!("query-history fixture does not collect this stream"),
        TelemetryStream::PlanDefinitions => vec![TelemetryRecord::PlanDefinition(PlanDefinition {
            identity: identity.clone(),
            id: identity.definition_id(&source).unwrap(),
            query_definition_id: Some(identity.query.definition_id(&source).unwrap()),
            source_text_bytes: Some("200".into()),
            plan: culprit_plans::redact::plan_in(
                "<ShowPlanXML><StmtSimple StatementText=\"SELECT 'private-value'\" /></ShowPlanXML>",
                culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL])
                    .unwrap()
                    .require(&engine_ids::MSSQL)
                    .unwrap()
                    .plan_policy(),
            ),
            engine_version: Some("16.0".into()),
            native_properties: [("compatibility_level".into(), "160".to_string())].into(),
        })],
    }
}
pub(super) async fn sealed(lease: &mut CaptureLease<'_>) -> CollectionManifest {
    seal_records(lease, records).await
}

async fn seal_records(
    lease: &mut CaptureLease<'_>,
    page: impl Fn(TelemetryStream) -> Vec<TelemetryRecord>,
) -> CollectionManifest {
    seal_source_records(lease, source(), page).await
}

async fn seal_source_records(
    lease: &mut CaptureLease<'_>,
    description: CollectionDescription,
    page: impl Fn(TelemetryStream) -> Vec<TelemetryRecord>,
) -> CollectionManifest {
    seal_requested_records(lease, request(), description, page).await
}

async fn seal_requested_records(
    lease: &mut CaptureLease<'_>,
    request: CollectionRequest,
    description: CollectionDescription,
    page: impl Fn(TelemetryStream) -> Vec<TelemetryRecord>,
) -> CollectionManifest {
    let streams = request.collection().streams().to_vec();
    let mut files = crate::collector::record_verification::create_bound(
        crate::collector::capture::test_capture_admission(),
        lease.directory(),
        request,
        lease.identity().clone(),
        None,
        lease.binding_seal(),
    )
    .unwrap();
    lease.source_started().await.unwrap();
    // A history that names its server is confirmed with what was read of it at the end.
    let completion = match description.query_history() {
        Some(history) if description.observation.requires_completion() => {
            SourceCompletion::QueryHistory(Box::new(history.clone()))
        }
        _ => SourceCompletion::Verified,
    };
    files.describe(description).unwrap();
    for (index, stream) in streams.into_iter().enumerate() {
        files.begin_page(index).unwrap();
        assert!(files.write_page(index, &page(stream)).unwrap().is_none());
        files.seal(index).unwrap();
    }
    files.confirm_source(completion).unwrap();
    lease.source_closed(SourceShutdown::Quiescent).await.unwrap();
    files.finish(0).unwrap()
}
pub(crate) async fn complete(outbox: &mut Outbox) -> CollectionManifest {
    complete_for(outbox, "fixture").await
}
pub(crate) async fn complete_for(outbox: &mut Outbox, connection: &str) -> CollectionManifest {
    let mut lease = outbox.reserve(connection, &request()).await.unwrap();
    let manifest = sealed(&mut lease).await;
    lease.finish().await.unwrap();
    manifest
}

// A plugin can supply a native query definition without any Query Store-specific metrics.
// Generate the definition ID from the same database identity that owns the capture.
fn marked_query_history(engine: &culprit_model::EngineId) -> (CollectionDescription, QueryDefinition) {
    let snapshot = disclosure_snapshot::marked_snapshot(engine);
    let query = &snapshot.workload.as_ref().unwrap().queries[0];
    let (from, until) = request().bounds().unwrap();
    let source = CollectionDescription {
        partition: SourcePartition::Target,
        target: snapshot.identity.unwrap().into(),
        source: "fixture-statistics".into(),
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            interval: TelemetryInterval {
                native_id: "period".into(),
                from: from.to_rfc3339(),
                until: until.to_rfc3339(),
            },
            recording: culprit_protocol::IntervalRecording::Throughout,
            query_ids: culprit_protocol::QueryIdGeneration::InTarget,
            acquisition_owner: None,
            population_catalog: None,
            population_binding: QueryHistoryPopulationBinding::Unknown,
            waits: None,
            unlisted: vec![],
            dimensions: Default::default(),
            native_properties: Default::default(),
        }),
        continuity: SourceContinuity::Unverified,
    };
    let identity = NativeQueryIdentity { query_id: query.id.clone(), qualifiers: Default::default() };
    let row = QueryDefinition {
        id: identity.definition_id(&source).unwrap(),
        identity,
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        variant_family: None,
        context: Default::default(),
        context_available: false,
        source_text_bytes: Some(query.text.len().to_string()),
        sql: DefinitionPayload::from_redacted_text(query.text.clone()),
    };
    (source, row)
}

#[tokio::test]
async fn every_engine_rechecks_marked_definitions_before_sealing_the_outbox_payload() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in disclosure_snapshot::engines() {
        let temp = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temp);
        let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
        let (description, row) = marked_query_history(&engine);
        assert_eq!(description.target.engine(), engine);
        let id = row.id.clone();
        let manifest = seal_source_records(&mut lease, description, |stream| {
            if stream == TelemetryStream::QueryDefinitions {
                vec![TelemetryRecord::QueryDefinition(row.clone())]
            } else {
                vec![]
            }
        })
        .await;
        lease.finish().await.unwrap();

        let grammar = roster.require(&engine).unwrap().grammar();
        let expected = culprit_model::sql::redact_sql_with_grammar(&disclosure_probe::planted_sql(), grammar);
        let path = root.join("captures").join(&manifest.capture.observation_id);
        let mut seen = 0;
        for file in &manifest.files {
            let payload = fs::read_to_string(path.join(&file.file)).unwrap();
            assert_eq!(disclosure_probe::violation(&payload), None, "{} {}", engine.as_str(), file.file);
            for line in payload.lines() {
                let exported = ExportedRecord::decode_current(line.as_bytes()).unwrap();
                let TelemetryRecord::QueryDefinition(definition) = exported.record else { panic!("unexpected row") };
                assert_eq!(definition.id, id);
                assert_eq!(definition.sql, DefinitionPayload::from_redacted_text(expected.clone()));
                assert_eq!(definition.sql.clone_redacted_for_grammar(grammar), definition.sql);
                seen += 1;
            }
        }
        assert_eq!(seen, 1, "{}", engine.as_str());
    }
}

#[tokio::test]
async fn the_sealed_outbox_payload_rechecks_source_sql_and_plans_before_delivery() {
    use disclosure_probe::{TABLE, VALUE, planted_sql, violation};

    for (statement, expect_table) in
        [(format!("SELECT * FROM {TABLE} WHERE k = N'{VALUE}'"), true), (planted_sql(), false)]
    {
        let temp = tempfile::tempdir().unwrap();
        let (path, mut outbox) = box_at(&temp);
        let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
        let manifest = seal_records(&mut lease, |stream| {
            let mut rows = records(stream);
            // A digest authenticates bytes, not their disclosure. Exercise the export boundary with a producer
            // that mistakenly stamped unredacted input, including a literal embedded in the native plan.
            for record in &mut rows {
                match record {
                    TelemetryRecord::QueryDefinition(row) => {
                        let raw = statement.clone();
                        assert!(violation(&raw).is_some());
                        row.sql = DefinitionPayload::from_redacted_text(raw);
                    }
                    TelemetryRecord::PlanDefinition(row) => {
                        let raw =
                            format!(r#"<ShowPlanXML><StmtSimple StatementText="SELECT '{VALUE}'" /></ShowPlanXML>"#);
                        row.plan = DefinitionPayload::from_redacted_text(raw);
                    }
                    _ => {}
                }
            }
            rows
        })
        .await;
        lease.finish().await.unwrap();

        let directory = path.join("captures").join(&manifest.capture.observation_id);
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let owner = roster.require(&engine_ids::MSSQL).unwrap();
        let mut queries = 0;
        let mut plans = 0;
        for file in &manifest.files {
            let payload = fs::read_to_string(directory.join(&file.file)).unwrap();
            assert_eq!(violation(&payload), None, "{}", file.file);
            for line in payload.lines() {
                let exported: ExportedRecord = serde_json::from_str(line).unwrap();
                match exported.record {
                    TelemetryRecord::QueryDefinition(row) => {
                        let DefinitionPayload::Available { ref text, .. } = row.sql else { panic!("query missing") };
                        if expect_table {
                            assert!(text.contains(TABLE), "the redacted template must reach the outbox");
                        }
                        // This producer supplied no ingress recompile fact. Export may sanitize the bytes, but
                        // it cannot infer a missing fact from the retained template.
                        let expected = culprit_model::sql::redact_sql_with_grammar(&statement, owner.grammar());
                        assert_eq!(row.sql, DefinitionPayload::from_redacted_text(expected));
                        assert_eq!(row.sql.clone_redacted_for_grammar(owner.grammar()), row.sql);
                        queries += 1;
                    }
                    TelemetryRecord::PlanDefinition(row) => {
                        let DefinitionPayload::Available { ref text, .. } = row.plan else { panic!("plan missing") };
                        assert_eq!(culprit_plans::redact::plan_in(text, owner.plan_policy()), row.plan);
                        plans += 1;
                    }
                    _ => {}
                }
            }
        }
        assert_eq!((queries, plans), (1, 1));
    }
}

#[tokio::test]
async fn sealed_capture_and_native_rows_round_trip_through_protocol_without_changing_original_bytes() {
    type ProtocolManifest = culprit_protocol::CollectionManifest<
        CollectionRequest,
        DiagnosticInvestigationLineage,
        CollectionDescription,
        ReadWorkMetrics,
    >;

    for saved in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let (path, mut outbox) = box_at(&temp);
        let manifest = if saved {
            let route = crate::collector::analytical::test_support::fixture_capture_route("fixture");
            let mut lease = outbox.reserve_saved("fixture", &request(), route).await.unwrap();
            let manifest = sealed(&mut lease).await;
            lease.finish().await.unwrap();
            manifest
        } else {
            complete(&mut outbox).await
        };
        let capture = path.join("captures").join(&manifest.capture.observation_id);
        let bytes = fs::read(capture.join("manifest.json")).unwrap();
        let lowered: saved_binding::ManifestRead<ProtocolManifest> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(lowered.local_saved_binding.is_some(), saved);
        let sealed = saved_binding::ManifestWithBinding {
            manifest: &lowered.manifest,
            local_saved_binding: lowered.local_saved_binding.as_ref(),
        };
        let mut serialized = Vec::new();
        culprit_protocol::write_in_manifest(&mut serialized, &sealed).unwrap();
        serialized.push(b'\n');
        assert_eq!(serialized, bytes);
        for file in &manifest.files {
            let bytes = fs::read(capture.join(&file.file)).unwrap();
            if file.rows == 0 {
                assert!(bytes.is_empty());
                continue;
            }
            let rows = bytes.strip_suffix(b"\n").unwrap().split(|byte| *byte == b'\n');
            for line in rows {
                let native: ExportedRecord = serde_json::from_slice(line).unwrap();
                let lowered: culprit_protocol::ExportedRecord<TelemetryRecord> = serde_json::from_slice(line).unwrap();
                assert_eq!(serde_json::to_vec(&lowered).unwrap(), line);
                assert_eq!(lowered.payload_sha256().unwrap(), native.payload_sha256().unwrap());
            }
        }
    }
}
pub(crate) fn box_at(temp: &tempfile::TempDir) -> (PathBuf, Outbox) {
    let path = temp.path().join("outbox");
    let outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    (path, outbox)
}
/// What `verify` and `replay` answer for a capture that has no result. Neither may call it damaged.
async fn why_no_result(path: &Path, outbox: &mut Outbox, observation: &str) -> String {
    let verified = outbox.verify(observation).await.err().unwrap();
    let destination = path.with_file_name("replay-without-a-result");
    let admission = crate::collector::capture::test_capture_admission();
    let replayed = Outbox::replay(admission, path, observation, &destination).await.err().unwrap();
    assert_eq!((kind(&verified), kind(&replayed)), (OutboxProblem::NoResult, OutboxProblem::NoResult));
    assert_eq!(verified.message, replayed.message);
    assert!(verified.message.contains(observation) && verified.message.contains("fixture"), "{}", verified.message);
    assert!(!destination.exists(), "a refused replay leaves nothing behind");
    verified.message
}
async fn journal_fault(outbox: &Outbox, sql: &'static str) {
    outbox
        .files
        .run(|| {
            move |files| {
                files.journal.test_conn().execute_batch(sql).unwrap();
                Ok(())
            }
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn outbox_reservation_releases_sqlite_detail_only_to_the_local_presenter() {
    use culprit_model::error::{FailureClass, IoFailure, local_operation_error_detail};

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("private-path-canary");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let native_text = outbox
        .files
        .run(|| {
            |files| {
                files.journal.test_conn().execute_batch("PRAGMA query_only=ON").unwrap();
                let cause = files.journal.test_conn().execute("UPDATE metadata SET sequence=sequence", []).unwrap_err();
                let rusqlite::Error::SqliteFailure(code, Some(message)) = cause else { panic!("{cause:?}") };
                assert_eq!(code.extended_code.get(), rusqlite::ffi::SQLITE_READONLY);
                Ok(message)
            }
        })
        .await
        .unwrap();

    let error = outbox.reserve("fixture", &request()).await.err().unwrap();

    assert_eq!(error.code, culprit_model::ErrorCode::QueryFailed);
    assert_eq!(kind(&error), OutboxProblem::Storage);
    assert_eq!(error.message, problem(OutboxProblem::Storage).message);
    assert_eq!(error.hint, None);
    let diagnostic = error.diagnostic().unwrap();
    let Some(FailureClass::Io { kind: IoFailure::Permission, code: Some(code) }) = diagnostic.class else {
        panic!("expected a permission failure with a storage code");
    };
    assert_eq!((code.namespace(), code.number()), ("sqlite", rusqlite::ffi::SQLITE_READONLY));
    assert!(diagnostic.locator_in_test().unwrap().starts_with("culprit_collector_host::outbox::repository:"));
    let local = local_operation_error_detail(&error).unwrap();
    assert!(local.contains(&native_text));
    assert!(!local.contains("private-path-canary"));
    for shared in [format!("{error:?}"), serde_json::to_string(&error).unwrap()] {
        assert!(!shared.contains(&native_text));
        assert!(!shared.contains("private-path-canary"));
    }
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!(status.captures, 0);
    for saved in crate::collector::journal_open::tests::sidecars(&path.join("journal.sqlite3")).into_iter().flatten() {
        let text = String::from_utf8_lossy(&saved);
        assert!(!text.contains(&native_text));
        assert!(!text.contains("private-path-canary"));
    }
}

#[tokio::test]
async fn delivery_prepares_sealed_data_during_capture_and_retains_the_single_filesystem_owner() {
    let root = tempfile::TempDir::new().unwrap();
    let path = root.path().join("outbox");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    outbox.recover().await.unwrap();
    let first = complete(&mut outbox).await;
    let delivery = outbox.delivery();
    let mut active = outbox.reserve("fixture", &request()).await.unwrap();
    let status = delivery.status(50, None).await.unwrap();
    assert_eq!(status.captures, 2);
    assert_eq!(status.ready, 1);
    let contract = culprit_evidence::delivery::contract::Contract::new(
        "pipeline".into(),
        "shard-0".into(),
        "file:test".into(),
        digest(b"schema"),
    )
    .unwrap();
    let prepared = delivery.prepare(&first.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    assert_eq!(prepared.manifest().capture, first.capture);
    assert!(delivery.prepare(&active.identity().observation_id, contract, vec![]).await.is_err());
    sealed(&mut active).await;
    active.finish().await.unwrap();
    drop(outbox);
    assert_eq!(
        Outbox::open(crate::collector::capture::test_capture_admission(), &path).err().unwrap().detail,
        Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::Locked))
    );
    drop(delivery);
    Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
}

#[tokio::test]
async fn volume_loss_preserves_the_remote_namespace_and_advances_epoch_and_sequence_before_new_capture() {
    use crate::collector::delivery::{
        object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
        recovery::{RecoveryStore, stage_and_commit},
    };
    let remote = tempfile::TempDir::new().unwrap();
    let contract = Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&remote.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let original = tempfile::TempDir::new().unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &original.path().join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    assert_eq!(kind(&outbox.reserve("fixture", &request()).await.err().unwrap()), OutboxProblem::RecoveryRequired);
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(&owner, 0).await.unwrap();
    let first = complete(&mut outbox).await;
    let prepared = outbox.delivery().prepare(&first.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    drop(prepared);
    drop(outbox);
    drop(original);
    drop(owner);
    let replacement = tempfile::TempDir::new().unwrap();
    let owner = store.acquire().await.unwrap();
    let recovered = store.diagnostic_heads(None, 1).await.unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &replacement.path().join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(&owner, recovered.high_sequence).await.unwrap();
    let second = complete(&mut outbox).await;
    let a = first.capture.revision.unwrap();
    let b = second.capture.revision.unwrap();
    assert_eq!(a.outbox_id, b.outbox_id);
    assert_eq!((a.owner_epoch.as_str(), a.sequence.as_str()), ("1", "1"));
    assert_eq!((b.owner_epoch.as_str(), b.sequence.as_str()), ("2", "2"));
}

#[tokio::test]
async fn remote_epoch_activation_refuses_wrong_store_reused_owners_and_unconfirmed_source_work() {
    use culprit_evidence::delivery::mutations::Fence;
    let root = tempfile::TempDir::new().unwrap();
    let store_id = digest(b"recovery store");
    let fence = Fence::issued(7, "owner".into(), store_id.clone()).unwrap();
    let path = root.path().join("outbox");
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &path,
        OutboxLimits::default(),
        &store_id,
    )
    .unwrap();
    outbox.recover().await.unwrap();
    let wrong = Fence::issued(7, "owner".into(), digest(b"other store")).unwrap();
    assert!(outbox.begin_remote_epoch(&wrong, 80).await.is_err());
    outbox.begin_remote_epoch(&fence, 80).await.unwrap();
    assert!(outbox.begin_remote_epoch(&fence, 80).await.is_err());
    let first = complete(&mut outbox).await;
    assert_eq!(first.capture.revision.unwrap().sequence, "81");
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    assert!(outbox.begin_remote_epoch(&fence, 1).await.is_err());
    let next = Fence::issued(8, "next-owner".into(), store_id.clone()).unwrap();
    outbox.begin_remote_epoch(&next, 1).await.unwrap();
    let mut active = outbox.reserve("fixture", &request()).await.unwrap();
    assert_eq!(active.identity().revision.as_ref().unwrap().sequence, "82");
    active.source_started().await.unwrap();
    drop(active);
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    let report = outbox.recover().await.unwrap();
    assert_eq!(report.source_debts, 1);
    // The interrupted read may still run. Its own connection waits, and any other one is read again.
    let future = Fence::issued(9, "future-owner".into(), store_id).unwrap();
    outbox.begin_remote_epoch(&future, 82).await.unwrap();
    let refused = outbox.reserve("fixture", &request()).await.err().unwrap();
    assert_eq!(kind(&refused), OutboxProblem::SourceUnconfirmed);
    let waiting = outbox.unsettled().await.unwrap();
    assert_eq!(waiting.iter().map(|capture| capture.connection.as_str()).collect::<Vec<_>>(), ["fixture"]);
    let other = outbox.reserve("another", &request()).await.unwrap();
    assert_eq!(other.identity().revision.as_ref().unwrap().sequence, "83");
}

#[tokio::test]
async fn verified_remote_eviction_reclaims_payload_and_metadata_quota_without_reusing_revisions() {
    use crate::collector::delivery::{
        object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
        recovery::{RecoveryStore, stage_and_commit},
    };
    let root = tempfile::TempDir::new().unwrap();
    let contract = Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&root.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits { max_captures: 1, ..Default::default() },
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(&owner, 0).await.unwrap();
    let mut head = None;
    for sequence in 1..=6 {
        let manifest = complete(&mut outbox).await;
        assert_eq!(manifest.capture.revision.as_ref().unwrap().sequence, sequence.to_string());
        let delivery = outbox.delivery();
        let prepared = delivery.prepare(&manifest.capture.observation_id, contract.clone(), vec![]).await.unwrap();
        let committed = stage_and_commit(&store, &owner, head.as_deref(), &prepared).await.unwrap();
        assert!(delivery.evict(&committed).await.unwrap());
        assert!(delivery.evict(&committed).await.unwrap(), "repeating an acknowledged eviction is harmless");
        head = Some(committed.manifest().range_id.clone());
        let status = outbox.status(50, None).await.unwrap();
        assert_eq!(status.captures, 0);
        assert_eq!(status.charged_bytes, 0);
        let key = manifest.description.unwrap().captured_range().unwrap();
        assert!(outbox.captured_range(&key).await.unwrap().is_none());
        assert!(store.captured_range(&key).await.unwrap().is_some());
        assert!(std::fs::read_dir(root.path().join("outbox/captures")).unwrap().next().is_none());
    }
    drop(outbox);
    Outbox::open(crate::collector::capture::test_capture_admission(), &root.path().join("outbox"))
        .unwrap()
        .recover()
        .await
        .unwrap();
}

fn kind(error: &Error) -> OutboxProblem {
    match error.detail {
        Some(culprit_model::ErrorDetail::Outbox(kind)) => kind,
        _ => panic!("expected an outbox problem"),
    }
}

#[tokio::test]
async fn revisions_are_ordered_and_allocations_are_not_reused_after_reopening() {
    let temp = tempfile::TempDir::new().unwrap();
    let (path, mut outbox) = box_at(&temp);
    let first = complete(&mut outbox).await;
    let second = complete(&mut outbox).await;
    let a = first.capture.revision.unwrap();
    let b = second.capture.revision.unwrap();
    assert_eq!(a.owner_epoch, b.owner_epoch);
    assert_eq!((a.sequence.as_str(), b.sequence.as_str()), ("1", "2"));
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    let third = complete(&mut outbox).await.capture.revision.unwrap();
    assert_eq!(third.outbox_id, a.outbox_id);
    assert_eq!(third.owner_epoch, "2");
    assert_eq!(third.sequence, "1");
}
#[tokio::test]
async fn replay_preserves_all_bytes_batches_and_revision_without_allocating_a_capture() {
    let temp = tempfile::TempDir::new().unwrap();
    let (path, mut outbox) = box_at(&temp);
    let manifest = complete(&mut outbox).await;
    let before = outbox.status(20, None).await.unwrap();
    let destination = temp.path().join("replayed");
    let replay = Outbox::replay(
        crate::collector::capture::test_capture_admission(),
        &path,
        &manifest.capture.observation_id,
        &destination,
    )
    .await
    .unwrap();
    assert_eq!(replay.capture, manifest.capture);
    assert_eq!(replay.batches, 4);
    for name in request()
        .collection()
        .streams()
        .iter()
        .copied()
        .map(|stream| stream.file_name())
        .chain(std::iter::once("manifest.json"))
    {
        assert_eq!(
            fs::read(path.join("captures").join(&manifest.capture.observation_id).join(name)).unwrap(),
            fs::read(destination.join(name)).unwrap()
        );
    }
    assert_eq!(outbox.status(20, None).await.unwrap().captures, before.captures);
    assert!(
        Outbox::replay(
            crate::collector::capture::test_capture_admission(),
            &path,
            &manifest.capture.observation_id,
            &destination
        )
        .await
        .is_err()
    );
}
#[tokio::test]
async fn quota_is_reserved_before_work_and_status_is_readable_while_owner_holds_lock() {
    let temp = tempfile::TempDir::new().unwrap();
    let path = temp.path().join("outbox");
    let limits = OutboxLimits { max_bytes: 1024 * 1024, max_captures: 1 };
    let mut outbox = Outbox::create(crate::collector::capture::test_capture_admission(), &path, limits).unwrap();
    assert_eq!(kind(&outbox.reserve("fixture", &request()).await.err().unwrap()), OutboxProblem::BytesFull);
    assert_eq!(Outbox::inspect(&path, 10, None).await.unwrap().captures, 0);
    assert_eq!(
        kind(&Outbox::open(crate::collector::capture::test_capture_admission(), &path).err().unwrap()),
        OutboxProblem::Locked
    );
    let mut small = request();
    small.budget.page_bytes = 1024;
    small.budget.total_bytes = 1024;
    let lease = outbox.reserve("fixture", &small).await.unwrap();
    drop(lease);
    assert_eq!(Outbox::inspect(&path, 10, None).await.unwrap().unfinished, 1);
}
#[tokio::test]
async fn failed_commit_does_not_publish_batches_or_cursor_and_can_roll_forward() {
    let temp = tempfile::TempDir::new().unwrap();
    let (_path, mut outbox) = box_at(&temp);
    let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
    let manifest = sealed(&mut lease).await;
    journal_fault(
        lease.outbox,
        "CREATE TRIGGER fail_head BEFORE INSERT ON range_heads BEGIN SELECT RAISE(ABORT,'fault'); END;",
    )
    .await;
    assert!(lease.finish().await.is_err());
    assert_eq!(outbox.status(10, None).await.unwrap().ready, 0);
    assert_eq!(
        outbox
            .files
            .run(|| |files| Ok(files
                .journal
                .test_conn()
                .query_row("SELECT count(*) FROM batches", [], |row| row.get::<_, u32>(0))
                .unwrap()))
            .await
            .unwrap(),
        0
    );
    journal_fault(&outbox, "DROP TRIGGER fail_head").await;
    let report = outbox.recover().await.unwrap();
    assert_eq!(report.committed, 1);
    assert_eq!(outbox.verify(&manifest.capture.observation_id).await.unwrap().capture, manifest.capture);
    assert_eq!(outbox.recover().await.unwrap().committed, 0);
}
#[tokio::test]
async fn corruption_quarantines_the_capture_and_removes_its_cursor() {
    let temp = tempfile::TempDir::new().unwrap();
    let (path, mut outbox) = box_at(&temp);
    let manifest = complete(&mut outbox).await;
    let capture = outbox
        .files
        .run(|| {
            let id = manifest.capture.observation_id.clone();
            move |files| files.journal.capture(&id)
        })
        .await
        .unwrap();
    let range = artifacts::validate(
        crate::collector::capture::test_capture_admission().as_ref(),
        &path.join("captures").join(&manifest.capture.observation_id),
        &capture,
        None,
    )
    .unwrap()
    .range()
    .unwrap();
    assert!(outbox.captured_range(&range).await.unwrap().is_some());
    let file = path.join("captures").join(&manifest.capture.observation_id).join("runtime.ndjson");
    let mut bytes = fs::read(&file).unwrap();
    let position = bytes.windows(b"9007199254740993".len()).position(|value| value == b"9007199254740993").unwrap();
    bytes[position] = b'8';
    assert!(serde_json::from_slice::<ExportedRecord>(&bytes).is_ok());
    fs::write(&file, bytes).unwrap();
    let id = &manifest.capture.observation_id;
    for damaged in [format!("captures/{id}/runtime.ndjson"), format!("captures/{id}")] {
        let error = outbox.verify(id).await.unwrap_err();
        assert_eq!(kind(&error), OutboxProblem::Integrity);
        let text = &error.message;
        assert!(text.contains(&format!("{damaged} in the telemetry outbox")), "{text}");
        assert!(text.contains("`culprit collect outbox discard`") && text.contains("`--quarantined`"), "{text}");
    }
    assert!(outbox.captured_range(&range).await.unwrap().is_none());
    assert!(file.exists());
    assert_eq!(outbox.status(10, None).await.unwrap().entries[0].state, OutboxCaptureState::Quarantined);
}

#[tokio::test]
async fn a_mismatched_journal_receipt_prevents_replay_and_quarantines_on_verification() {
    let temp = tempfile::TempDir::new().unwrap();
    let (path, mut outbox) = box_at(&temp);
    let manifest = complete(&mut outbox).await;
    journal_fault(&outbox, "UPDATE batches SET sha='incorrect'").await;
    let destination = temp.path().join("replay");
    assert_eq!(
        kind(
            &Outbox::replay(
                crate::collector::capture::test_capture_admission(),
                &path,
                &manifest.capture.observation_id,
                &destination
            )
            .await
            .unwrap_err()
        ),
        OutboxProblem::Integrity
    );
    assert!(!destination.join("manifest.json").exists());
    assert_eq!(kind(&outbox.verify(&manifest.capture.observation_id).await.unwrap_err()), OutboxProblem::Integrity);
    assert_eq!(outbox.status(10, None).await.unwrap().entries[0].state, OutboxCaptureState::Quarantined);
}

#[tokio::test]
async fn status_pages_across_owner_epochs_without_repeating_entries() {
    let temp = tempfile::TempDir::new().unwrap();
    let (path, mut outbox) = box_at(&temp);
    let first = complete(&mut outbox).await;
    let second = complete(&mut outbox).await;
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    let third = complete(&mut outbox).await;
    let mut cursor = None;
    let mut observations = Vec::new();
    loop {
        let status = Outbox::inspect(&path, 1, cursor.as_deref()).await.unwrap();
        assert_eq!(status.captures, 3);
        observations.extend(status.entries.into_iter().map(|entry| entry.capture.observation_id));
        cursor = status.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        observations,
        [third.capture.observation_id, second.capture.observation_id, first.capture.observation_id]
    );
}

#[tokio::test]
async fn unexpected_or_linked_artifacts_cannot_be_committed() {
    let temp = tempfile::TempDir::new().unwrap();
    let (path, mut outbox) = box_at(&temp);
    let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
    let manifest = sealed(&mut lease).await;
    fs::write(lease.directory().join("unexpected"), b"not a capture artifact").unwrap();
    assert_eq!(kind(&lease.finish().await.unwrap_err()), OutboxProblem::Integrity);
    assert_eq!(outbox.status(10, None).await.unwrap().ready, 0);
    fs::remove_file(path.join("captures").join(&manifest.capture.observation_id).join("unexpected")).unwrap();
    assert_eq!(outbox.recover().await.unwrap().committed, 1);

    #[cfg(unix)]
    {
        let directory = path.join("captures").join(&manifest.capture.observation_id);
        let file = directory.join("runtime.ndjson");
        let outside = temp.path().join("runtime.ndjson");
        fs::rename(&file, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &file).unwrap();
        assert_eq!(kind(&outbox.verify(&manifest.capture.observation_id).await.unwrap_err()), OutboxProblem::Integrity);
        assert!(outside.exists());
    }
}
#[tokio::test]
async fn missing_journal_or_unknown_capture_data_never_reinitializes_history() {
    let temp = tempfile::TempDir::new().unwrap();
    let (path, outbox) = box_at(&temp);
    drop(outbox);
    fs::remove_file(path.join("journal.sqlite3")).unwrap();
    assert!(Outbox::open(crate::collector::capture::test_capture_admission(), &path).is_err());
    assert!(!path.join("journal.sqlite3").exists());
    let other = temp.path().join("other");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &other, OutboxLimits::default()).unwrap();
    let unknown = other.join("captures").join("unknown");
    fs::create_dir(&unknown).unwrap();
    let refused = outbox.recover().await.unwrap_err();
    assert_eq!(kind(&refused), OutboxProblem::Integrity);
    assert!(refused.message.contains("`captures/unknown`"), "{}", refused.message);
    assert!(refused.message.contains("nothing was changed"), "{}", refused.message);
    assert!(unknown.exists());
    // What the message advises is enough.
    fs::rename(&unknown, temp.path().join("moved")).unwrap();
    outbox.recover().await.unwrap();
}

/// The provider stays open for the next read of its server, and with it what the last capture gave it.
#[tokio::test]
async fn log_positions_that_somebody_still_has_do_not_keep_the_files_of_a_closed_outbox() {
    let temp = tempfile::TempDir::new().unwrap();
    let (path, mut outbox) = box_at(&temp);
    let lease = outbox.reserve("fixture", &request()).await.unwrap();
    let positions = lease.log_positions();
    assert!(positions.go_on(&digest(b"log")).await.unwrap().is_none());
    drop(lease);
    drop(outbox);
    let error = positions.go_on(&digest(b"log")).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceNotReady);
    Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
}

#[tokio::test]
async fn crash_child() {
    let Ok(phase) = std::env::var("CULPRIT_OUTBOX_CRASH_PHASE") else {
        return;
    };
    let path = PathBuf::from(std::env::var_os("CULPRIT_OUTBOX_CRASH_PATH").unwrap());
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
    if phase == "reserved" {
        std::process::exit(73);
    }
    if phase == "active" {
        lease.source_started().await.unwrap();
        // It dies while it reads a server's log through the connection.
        assert!(lease.log_positions().go_on(&digest(b"log")).await.unwrap().is_none());
        std::process::exit(73);
    }
    let manifest = sealed(&mut lease).await;
    if phase == "sealed" {
        std::process::exit(73);
    }
    if phase == "transaction" {
        let directory = lease.directory().to_owned();
        lease
            .outbox
            .files
            .run(|| {
                move |files| -> Result<()> {
                    let capture = files.journal.capture(&manifest.capture.observation_id).unwrap();
                    let candidate = files.commit_candidate(&capture, &directory).unwrap();
                    let _transaction = files.prepare_capture_commit(&candidate).unwrap();
                    std::process::exit(73);
                }
            })
            .await
            .unwrap();
    }
    lease.finish().await.unwrap();
    std::process::exit(73);
}
#[test]
fn temporary_storage_failures_do_not_establish_artifact_damage() {
    use culprit_model::error::{FailureClass, IoFailure};
    assert!(matches!(ValidationError::from(storage()), ValidationError::Unavailable(_)));
    let read_error = |kind| {
        ValidationError::from(problem(OutboxProblem::Integrity).with_class(FailureClass::Io { kind, code: None }))
    };
    for kind in [IoFailure::Permission, IoFailure::Full] {
        assert!(matches!(read_error(kind), ValidationError::Unavailable(_)));
    }
    for kind in [IoFailure::NotFound, IoFailure::Corrupt] {
        assert!(matches!(read_error(kind), ValidationError::Artifact(_)));
    }
}

#[tokio::test]
async fn process_death_at_each_commit_boundary_recovers_without_a_source_read() {
    for phase in ["reserved", "active", "sealed", "transaction", "committed"] {
        let temp = tempfile::TempDir::new().unwrap();
        let (path, outbox) = box_at(&temp);
        drop(outbox);
        crate::collector::run_crash_case(module_path!(), "crash_child", |child| {
            child.env("CULPRIT_OUTBOX_CRASH_PHASE", phase).env("CULPRIT_OUTBOX_CRASH_PATH", &path);
        })
        .await;
        let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
        let report = outbox.recover().await.unwrap();
        let status = outbox.status(20, None).await.unwrap();
        assert_eq!(status.captures, 1);
        if phase == "active" {
            assert_eq!(report.source_debts, 1);
            assert_eq!(
                kind(&outbox.reserve("fixture", &request()).await.err().unwrap()),
                OutboxProblem::SourceUnconfirmed
            );
            let id = status.entries[0].capture.observation_id.clone();
            outbox.settle_source(&id).await.unwrap();
            assert_eq!(outbox.status(20, None).await.unwrap().source_debts, 0);
        } else if phase == "reserved" {
            assert_eq!(report.interrupted, 1);
            assert_eq!(status.ready, 0);
        } else {
            assert_eq!(status.ready, 1);
            assert_eq!(status.entries[0].capture.revision.as_ref().unwrap().owner_epoch, "1");
            let replay = Outbox::replay(
                crate::collector::capture::test_capture_admission(),
                &path,
                &status.entries[0].capture.observation_id,
                &temp.path().join("replay"),
            )
            .await
            .unwrap();
            assert_eq!(replay.capture, status.entries[0].capture);
        }
        let next = complete(&mut outbox).await;
        assert_eq!(next.capture.revision.unwrap().owner_epoch, "2");
        let lease = outbox.reserve("fixture", &request()).await.unwrap();
        let position = lease.log_positions().go_on(&digest(b"log")).await;
        assert!(position.expect("the log still belongs to the read that died").is_none());
    }
}

#[tokio::test]
async fn recovery_reports_the_rule_that_it_committed_and_inspect_preserves_it() {
    let root = tempfile::tempdir().unwrap();
    let (path, mut outbox) = box_at(&root);
    let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
    let manifest = sealed(&mut lease).await;
    fs::write(lease.directory().join(TelemetryStream::QueryRuntime.file_name()), b"changed").unwrap();
    drop(lease);
    let report = outbox.recover().await.unwrap();
    assert_eq!(report.quarantined, 1);
    let detail = &report.quarantine_details[0];
    assert_eq!(detail.observation_id, manifest.capture.observation_id);
    assert_eq!(detail.rule.as_ref().unwrap().to_string(), "outbox.record_file.size_matches");
    assert_eq!(report.quarantine_rules.by_rule.get(detail.rule.as_ref().unwrap()), Some(&1));
    drop(outbox);
    let status = Outbox::inspect(&path, 1, None).await.unwrap();
    assert_eq!(status.entries[0].state, OutboxCaptureState::Quarantined);
    assert_eq!(status.entries[0].quarantine_rule, detail.rule);
    assert_eq!(status.quarantine_rules, report.quarantine_rules);
}

#[tokio::test]
async fn startup_reports_existing_and_new_outbox_quarantines_once() {
    struct Reporter(std::sync::Mutex<Vec<String>>);

    impl crate::collector::service::ServiceReporter for Reporter {
        fn saved_outbox_quarantines(
            &self,
            entries: &[QuarantinedCapture],
            rules: &QuarantineCounts,
            omitted: u32,
        ) -> Result<()> {
            let mut ids = self.0.lock().unwrap();
            assert!(ids.is_empty(), "one persisted report at startup");
            assert_eq!(omitted, 0);
            assert_eq!(rules.by_rule.values().copied().collect::<Vec<_>>(), [2]);
            for entry in entries {
                assert_eq!(entry.connection, "fixture");
                assert_eq!(entry.rule.as_ref().unwrap().to_string(), "outbox.record_file.size_matches");
                ids.push(entry.observation_id.clone());
            }
            Ok(())
        }

        fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
            unreachable!("saved status is not a live collection event")
        }
        fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
            unreachable!("saved status is not a live delivery event")
        }
        fn source_notice(&self, _: &crate::collector::service::SourceNotice) -> Result<()> {
            unreachable!()
        }
    }

    let root = tempfile::tempdir().unwrap();
    let (path, mut outbox) = box_at(&root);
    let old = complete(&mut outbox).await.capture.observation_id;
    fs::write(path.join("captures").join(&old).join("runtime.ndjson"), b"changed").unwrap();
    assert!(outbox.verify(&old).await.is_err());
    let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
    let new = sealed(&mut lease).await.capture.observation_id;
    fs::write(lease.directory().join("runtime.ndjson"), b"changed").unwrap();
    drop(lease);
    drop(outbox);

    let reporter = Reporter(std::sync::Mutex::default());
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    let recovery = crate::collector::service::recover_outbox(&mut outbox, &reporter).await.unwrap();
    assert_eq!(recovery.quarantined, 1);
    assert_eq!(recovery.quarantine_details[0].observation_id, new);
    assert_eq!(reporter.0.into_inner().unwrap(), [old, new]);
    assert_eq!(outbox.delivery().take_quarantined(), [], "a running collector doesn't tell of them again");
}

#[tokio::test]
async fn forged_quarantine_rows_are_validated_and_distinct_rule_counts_are_bounded() {
    let root = tempfile::tempdir().unwrap();
    let (path, outbox) = box_at(&root);
    let mut request = request();
    request.budget.total_bytes = 1024;
    request.budget.page_bytes = 1024;
    outbox.files.run(|| move |files| {
        let capture = files.reserve("fixture", &request).unwrap().entry;
        let conn = files.journal.test_conn();
        let original = &capture.identity.observation_id;
        let state = repository::encode(&OutboxCaptureState::Quarantined)?;
        conn.execute("UPDATE captures SET state=?1,quarantine_rule=?2 WHERE observation_id=?3",
            rusqlite::params![state,"collector::file:12",original]).unwrap();
        for index in 0..133 {
            conn.execute(
                "INSERT INTO captures(observation_id,epoch,sequence,connection,collection,request_json,state,source_work,charged_bytes,quarantine_rule)
                 SELECT ?1,epoch,?2,connection,collection,request_json,state,source_work,charged_bytes,?3 FROM captures WHERE observation_id=?4",
                rusqlite::params![format!("{:032x}", 1000 + index), 1000 + index, format!("forged.rule_{index}"), original],
            ).unwrap();
        }
        Ok(())
    }).await.unwrap();
    let status = Outbox::inspect(&path, 500, None).await.unwrap();
    assert_eq!(status.quarantine_rules.by_rule.len(), 128);
    assert_eq!(status.quarantine_rules.overflow, 5);
    assert_eq!(status.quarantine_rules.unknown, 1);
    assert!(status.entries.last().unwrap().quarantine_rule.is_none());
    let saved = outbox.saved_quarantines().await.unwrap();
    assert_eq!(saved.entries.len(), 128);
    assert_eq!(saved.omitted, 6);
    assert_eq!(saved.quarantine_rules, status.quarantine_rules);
    let health = crate::collector::health::tests::health();
    health.outbox(&status).unwrap();
    let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert_eq!(body.lines().filter(|line| line.starts_with("culprit_collector_quarantined_current")).count(), 130);
    assert!(body.contains("culprit_collector_quarantined_current{owner=\"outbox\",rule=\"overflow\"} 5\n"));
    assert!(!body.contains("collector::file:12"));
}

/// A sample that waits for its diagnosis keeps the version of the controller that was to make it, and no other one ever
/// takes it. So a new controller needs a journal in which nothing waits yet.
#[test]
fn a_new_controller_version_comes_with_a_new_journal_version() {
    use repository::JOURNAL_VERSION;
    // The version of the controller and of the journal. Add a line for each change of one of them.
    const TOGETHER: &[(u32, i64)] = &[(25, 46), (25, 47), (25, 48), (25, 49)];
    let told =
        "DIAGNOSTIC_CONTROLLER_VERSION may only change together with JOURNAL_VERSION, or what waits is never diagnosed";
    assert_eq!(TOGETHER.last(), Some(&(DIAGNOSTIC_CONTROLLER_VERSION, JOURNAL_VERSION)), "{told}. Add both here");
    assert!(TOGETHER.windows(2).all(|pair| pair[0].1 < pair[1].1), "{told}");
}

#[tokio::test]
async fn the_previous_journal_format_is_refused_before_any_capture_read() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("outbox");
    drop(Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap());
    let database = path.join("journal.sqlite3");
    fs::remove_file(&database).unwrap();
    let identity = super::read_identity(&path).unwrap();
    let writer = rusqlite::Connection::open(&database).unwrap();
    writer.execute_batch(include_str!("tests/journal-v37.sql")).unwrap();
    writer
        .execute(
            "INSERT INTO metadata VALUES (?1,?2,1,1,0,1,0)",
            rusqlite::params![identity.id, repository::encode(&OutboxLimits::default()).unwrap()],
        )
        .unwrap();
    let original = request();
    writer.execute(
        "INSERT INTO captures(observation_id,epoch,sequence,connection,request_json,state,source_work,charged_bytes,collection)
          VALUES (?1,1,1,'saved-fixture',?2,'\"capturing\"','\"not-started\"',?3,?4)",
        rusqlite::params![
            "a".repeat(32),
            repository::encode(&original).unwrap(),
            repository::encode(&original).unwrap().len() as i64
                + CAPTURE_ALLOWANCE as i64
                + i64::from(original.budget.total_bytes),
            repository::encode(&original.collection()).unwrap()
        ],
    ).unwrap();
    drop(writer);

    let before = fs::read(&database).unwrap();
    assert_eq!(
        kind(&Outbox::open(crate::collector::capture::test_capture_admission(), &path).err().unwrap()),
        OutboxProblem::UnsupportedFormat
    );
    assert_eq!(kind(&Outbox::inspect(&path, 1, None).await.unwrap_err()), OutboxProblem::UnsupportedFormat);
    assert_eq!(fs::read(database).unwrap(), before);
}

#[test]
fn an_unsupported_capture_manifest_never_decodes_the_capture_body() {
    let directory = tempfile::tempdir().unwrap();
    for (header, expected) in [
        (br#"{"format_version":101}"#.as_slice(), OutboxProblem::UnsupportedFormat),
        (br#"{"format_version":102}"#.as_slice(), OutboxProblem::Integrity),
    ] {
        fs::write(directory.path().join("manifest.json"), header).unwrap();
        let error = artifacts::manifest_observed(directory.path(), &mut artifacts::NoObservation)
            .err()
            .expect("an incomplete header must never be treated as a manifest");
        assert_eq!(kind(&error), expected);
    }
}

#[test]
fn store_lifecycle_enforces_epoch_and_recovery_transitions() {
    let remote = RevisionAuthority::Recovery { store_id: "a".repeat(64) };
    let mut state = StoreLifecycle::initial();
    assert!(!state.is_recovered());
    assert_eq!(state.epoch(), None);
    assert!(!state.native_epoch_enabled());
    assert!(!state.native_reservation_started());
    assert!(!state.allows_reservation(&remote, true));
    assert!(!state.allows_reservation(&remote, false));
    assert!(state.allows_reservation(&RevisionAuthority::Local, false));

    state.finish_recovery();
    assert!(state.is_recovered());
    assert!(state.plan_diagnostic_epoch(7).unwrap());
    state.enter_diagnostic_epoch(7);
    assert_eq!(state.epoch(), Some(7));
    assert!(state.allows_reservation(&remote, true));
    assert!(!state.allows_reservation(&remote, false));
    assert!(!state.plan_diagnostic_epoch(7).unwrap());
    assert!(state.plan_diagnostic_epoch(8).is_err());

    assert!(state.plan_remote_epoch(8).is_err());
    assert!(!state.plan_remote_epoch(7).unwrap());
    state.enter_remote_epoch(7);
    assert!(state.native_epoch_enabled());
    assert!(!state.native_reservation_started());
    assert!(state.allows_reservation(&remote, false));
    assert!(state.plan_remote_epoch(7).is_err());

    state.record_reservation(7, true);
    assert!(!state.native_reservation_started());
    state.record_reservation(7, false);
    assert!(state.native_reservation_started());
    state.begin_recovery();
    assert!(!state.is_recovered());
    assert_eq!(state.epoch(), Some(7));
    assert!(state.native_reservation_started());
}

#[tokio::test]
async fn list_scoped_observation_ids_returns_empty_on_uninitialized_outbox_and_fails_on_partial_damage() {
    let base = std::env::temp_dir().join(format!(
        "culprit-outbox-uninit-ids-{}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let route = crate::collector::analytical::test_support::fixture_capture_route("saved-conn");
    let authority: CaptureReadAuthority = Arc::new(|| Ok(()));

    // 1. Nonexistent outbox directory -> empty list, not Storage error.
    let missing = base.join("never-created");
    let guard = culprit_model::limits::OperationGuard::new(std::time::Duration::from_secs(5)).unwrap();
    let ids = Outbox::list_scoped_observation_ids(&missing, route, authority.clone(), guard.handle())
        .await
        .expect("nonexistent outbox directory should yield empty id list");
    assert!(ids.is_empty());

    // 2. Empty existing outbox directory (no captures/, identity.json, or journal) -> empty list.
    let empty = base.join("empty-dir");
    std::fs::create_dir_all(&empty).unwrap();
    let guard = culprit_model::limits::OperationGuard::new(std::time::Duration::from_secs(5)).unwrap();
    let ids = Outbox::list_scoped_observation_ids(&empty, route, authority.clone(), guard.handle())
        .await
        .expect("empty uninitialized outbox directory should yield empty id list");
    assert!(ids.is_empty());

    // 3. Partially damaged outbox (captures/ exists without identity.json) -> fails closed.
    let damaged = base.join("damaged");
    std::fs::create_dir_all(damaged.join("captures")).unwrap();
    let guard = culprit_model::limits::OperationGuard::new(std::time::Duration::from_secs(5)).unwrap();
    assert!(
        Outbox::list_scoped_observation_ids(&damaged, route, authority, guard.handle()).await.is_err(),
        "partially damaged outbox must fail closed"
    );

    // 4. Scoped listing enforces an explicit row LIMIT (newest first).
    let bounded = base.join("bounded");
    let mut outbox =
        Outbox::create(crate::collector::capture::test_capture_admission(), &bounded, OutboxLimits::default()).unwrap();
    outbox.recover().await.unwrap();
    let mut created_ids = Vec::new();
    for _ in 0..3 {
        let mut active = outbox.reserve_saved("fixture", &request(), route).await.unwrap();
        created_ids.push(active.identity().observation_id.clone());
        sealed(&mut active).await;
        active.finish().await.unwrap();
    }
    drop(outbox);
    let identity = read_identity(&bounded).unwrap();
    let journal = repository::Journal::open_scoped(
        &bounded.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME),
        &identity.id,
    )
    .unwrap();
    let limited = journal.scoped_observation_ids_limited(route.id, route.generation, 2).unwrap();
    assert_eq!(limited.len(), 2, "scoped_observation_ids_limited must cap returned rows");
    assert_eq!(limited, vec![created_ids[2].clone(), created_ids[1].clone()]);
    let all = journal.scoped_observation_ids(route.id, route.generation).unwrap();
    assert_eq!(all.len(), 3);
    const { assert!(repository::Journal::MAX_SCOPED_OBSERVATION_IDS > 0) };

    let _ = std::fs::remove_dir_all(&base);
}
