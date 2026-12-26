use super::*;
use culprit_model::{
    coverage::SourceState,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    workload::StatementOrigin,
};
use culprit_native_collector::collector::analytical::test_support::local_snapshot_evidence_cases;
use culprit_protocol::{CollectionStatus, CollectionTarget, SourcePartition, SourceShutdown, TelemetryStream};
use culprit_workspace::LocalCaptureAnalysisKind;
use culprit_workspace::fixture_admission::cases::DatabasePropertiesCase;
use culprit_workspace::fixture_admission::cases::PerformanceCounterCase;
use culprit_workspace::fixture_admission::recorded::compilation_definition_evidence_cases;
use culprit_workspace::fixture_admission::recorded::database_properties_evidence;
use culprit_workspace::fixture_admission::recorded::performance_counter_evidence;
use culprit_workspace::reports::fixtures::ReportFixture;
use culprit_workspace::{
    AuthorizedLocalCaptureRequest, AuthorizedLocalCaptureScope, LocalCaptureIdsTask, LocalCaptureReader,
    LocalCaptureRequest, LocalCaptureTask,
};

#[tokio::test]
async fn original_governor_context_reaches_bounded_mcp_without_native_labels_new_reads_or_reset_claims() {
    use culprit_workspace::fixture_admission::cases::ResourceGovernorCounterCase as Case;
    use culprit_workspace::fixture_admission::recorded::resource_governor_counter_evidence;
    for case in Case::ALL {
        let (source, rows) = resource_governor_counter_evidence(case);
        let expected = source.observation.snapshot().unwrap().sources[0].state;
        let SourcePartition::InstanceLocal { epoch: Some(epoch), .. } = &source.partition else { panic!() };
        let epoch = epoch.clone();
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
            ),
        )
        .await;
        assert!(!error, "{case:?}: {value}");
        let report = &value["performance_counters"];
        assert_eq!(report["population"], "shared-server");
        assert!(report["database"].is_null() && report["native_database_id"].is_null());
        assert_eq!(report["source_state"], json!(expected));
        assert_eq!(report["read_complete"], true);
        let entries = report["entries"].as_array().unwrap();
        assert!(entries.len() <= 5);
        if !matches!(case, Case::Denied | Case::NoRows) {
            assert_eq!(entries.len(), 5);
            assert_eq!(entries[0]["resource_governor"]["kind"], "workload-group");
            assert_eq!(entries[4]["resource_governor"]["kind"], "resource-pool");
            for entry in entries {
                assert_eq!(entry["scope"], "server");
                assert_eq!(entry["reset"], json!(culprit_model::time::ResetMarker::Unknown));
                if case == Case::Unmapped {
                    assert!(entry["resource_governor"]["native_pool_id"].is_null());
                    assert!(entry["resource_governor"]["statistics_started_without_offset"].is_null());
                } else {
                    assert_eq!(entry["resource_governor"]["native_pool_id"], "2");
                    assert_eq!(
                        entry["resource_governor"]["statistics_started_without_offset"],
                        "2019-12-31T22:00:00.0000000"
                    );
                }
            }
        }
        let text = value.to_string();
        for private in [
            "same-as-database-label",
            "same-as-elastic-pool-label",
            "resource_governor_instance_epoch",
            "resource_governor_instance_id",
            "manifest_sha256",
            "payload_sha256",
            &epoch,
        ] {
            assert!(!text.contains(private), "{private}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(text.len() < 64 * 1024);
    }
}

#[tokio::test]
async fn every_shared_operational_report_reaches_the_existing_english_mcp_operation_without_native_work() {
    let keys = |value: &serde_json::Value| value.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    let mut section_forms = Vec::new();
    for case in local_snapshot_evidence_cases() {
        let kind: LocalCaptureAnalysisKind = serde_json::from_value(json!(case.analysis)).unwrap();
        let mut fixture = LocalCaptureFixture::snapshot(case.source, case.records).await;
        assert_eq!(fixture.manifest.status, CollectionStatus::Complete, "{}", case.analysis);
        let native = fixture.manifest.description.as_ref().unwrap().observation.snapshot().unwrap().clone();
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let (server, workspace) = server_and_workspace(&fixture, calls.clone(), roster.clone(), AgentAccess::Query);
        let (error, value) =
            culprit_model::i18n::scope_async("fr", analyze(&server, &fixture.manifest.capture.observation_id, kind))
                .await;
        assert!(!error, "{}: {value}", case.analysis);
        let report = &value[case.analysis];
        assert!(report.is_object(), "{}", case.analysis);
        if matches!(kind, LocalCaptureAnalysisKind::Mssql(_)) {
            let route = workspace.agent_read("local-evidence").unwrap();
            let reader =
                OutboxCaptureReader::directory(fixture.directory.clone(), CompletedCaptureBudget::default(), roster)
                    .unwrap();
            let operation = culprit_model::limits::OperationGuard::new(reader.timeout()).unwrap();
            let direct = culprit_model::i18n::scope_async(
                "en",
                workspace.analyze_local_capture(
                    &reader,
                    LocalCaptureRequest {
                        connection: "local-evidence",
                        route: Some(route.local_capture_route()),
                        observation_id: &fixture.manifest.capture.observation_id,
                        analysis: kind,
                        operation: operation.handle(),
                    },
                ),
            )
            .await
            .unwrap();
            use culprit_workspace::{LocalCapturedAnalysis, presentation::local_capture};
            assert_eq!(direct.kind(), kind);
            match direct {
                LocalCapturedAnalysis::Snapshot(original) => {
                    assert_eq!(report, &local_capture::native_snapshot(&original).unwrap(), "{}", case.analysis,)
                }
                LocalCapturedAnalysis::Mssql(_) => {
                    let native = culprit_model::i18n::scope("en", || local_capture::public_json(direct)).unwrap();
                    assert_eq!(value, native, "{}", case.analysis);
                }
                _ => panic!("expected a verified SQL Server report for {}", case.analysis),
            }
        }

        assert_eq!(value["analysis"], json!(kind));
        assert_eq!(value["historical_context"], true);
        assert_eq!(value["native_rows"], native.records);
        assert_eq!(value["observed_rows"], native.records);
        assert_eq!(value["read_complete"], true);
        assert_eq!(value["collected_from"], fixture.manifest.started_at);
        assert_eq!(value["collected_until"], json!(fixture.manifest.finished_at));
        assert_eq!(value["local_verification_bytes"], fixture.original_bytes());
        assert_eq!(value["original_read_bounds"], json!({"from":native.observed_from,"until":native.observed_until}));
        assert_eq!(value["native_sources"].as_array().unwrap().len(), native.sources.len());
        let title_key = match kind {
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::DatabaseProperties,
            ) => "view.database_properties.title",
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::SuspectPages,
            )) => "view.suspect_pages.title",
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Compilation,
            ) => "view.compilation.title",
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
            ) => "view.performance_counters.title",
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::TempdbMetadataMemory,
            )) => "view.tempdb_metadata_memory.title",
            _ => "",
        };
        if !title_key.is_empty() {
            let expected = culprit_model::i18n::scope("en", || culprit_model::i18n::t(title_key, &[]));
            let title =
                if report["header"].is_object() { &report["header"]["title"]["text"] } else { &report["title"] };
            assert_eq!(title, &json!(expected));
        }
        if let Some(entries) = report["entries"].as_array() {
            assert!(entries.len() <= 5);
            if let Some(available) = report["entries_available"].as_u64() {
                assert_eq!(report["entries_presented"], entries.len(), "{}", case.analysis);
                assert_eq!(report["entries_omitted"], available - entries.len() as u64, "{}", case.analysis);
            }
        }
        if report["body"].is_object() {
            let around = keys(&value).into_iter().filter(|key| key != case.analysis).collect::<Vec<_>>();
            section_forms.push((around, keys(report), keys(&value["native_sources"][0])));
        }
        if matches!(kind, LocalCaptureAnalysisKind::StatementWork) {
            assert_eq!(report["read_bounds"]["observed_from"], native.observed_from);
            assert_eq!(report["read_bounds"]["observed_until"], native.observed_until);
            for row in report["entries"].as_array().unwrap() {
                assert!(row.get("query_id").is_none());
                assert!(row.get("identity").is_none());
                assert_eq!(row["reference"].as_str().unwrap().len(), 64);
            }
        }
        let text = value.to_string();
        for private in [
            "manifest_sha256",
            "source_sha256",
            "payload_sha256",
            "qualifiers",
            "fixture.invalid",
            "private-current-work-sql",
        ] {
            assert!(!text.contains(private), "{}: {private}", case.analysis);
        }
        assert!(text.len() <= 64 * 1024);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let (error, again) = analyze(&server, &fixture.manifest.capture.observation_id, kind).await;
        assert!(!error);
        assert_eq!(again, value, "stable exact original capture references");
    }
    assert_eq!(
        section_forms.len(),
        6,
        "suspect pages, log rates, log components, clerks, tempdb metadata, pool settings"
    );
    assert!(section_forms.iter().all(|form| form == &section_forms[0]), "{section_forms:?}");
}

/// These sections hold no value from a table or a statement, so an agent sees them before it may see queries.
#[tokio::test]
async fn labels_and_values_reach_an_agent_without_the_query_grant() {
    use culprit_core::local_capture_analysis::MssqlCaptureAnalysis;
    let mut seen = std::collections::HashSet::new();
    for case in local_snapshot_evidence_cases() {
        let kind: LocalCaptureAnalysisKind = serde_json::from_value(json!(case.analysis)).unwrap();
        let LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::Section(section)) = kind else { continue };
        seen.insert(section);
        let mut fixture = LocalCaptureFixture::snapshot(case.source, case.records).await;
        drop(fixture.outbox.take());
        let id = &fixture.manifest.capture.observation_id;
        let mut answers = Vec::new();
        for access in [AgentAccess::Stats, AgentAccess::Query] {
            let roster = Arc::new(culprit_portable_roster::builtin_roster());
            let (server, _) = server_and_workspace(&fixture, Arc::new(AtomicUsize::new(0)), roster, access);
            let (error, answer) = analyze(&server, id, kind).await;
            assert!(!error, "{section:?} with {access:?}: {answer}");
            answers.push(answer);
        }
        assert_eq!(answers[0], answers[1], "{section:?}: the grant for queries adds nothing here");
    }
    assert_eq!(seen, culprit_mssql_portable::capture::LabelledSection::ALL.iter().copied().collect());
}

#[tokio::test]
async fn compact_performance_and_property_reports_keep_native_unavailable_and_partial_states() {
    for (kind, (source, rows)) in [
        (
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
            ),
            performance_counter_evidence(PerformanceCounterCase::Denied),
        ),
        (
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
            ),
            performance_counter_evidence(PerformanceCounterCase::NativePartial),
        ),
        (
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::DatabaseProperties,
            ),
            database_properties_evidence(DatabasePropertiesCase::Denied),
        ),
        (
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::DatabaseProperties,
            ),
            database_properties_evidence(DatabasePropertiesCase::NativePartial),
        ),
    ] {
        let expected = source.observation.snapshot().unwrap().sources[0].state;
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = analyze(&server, &fixture.manifest.capture.observation_id, kind).await;
        assert!(!error, "{value}");
        let name = serde_json::to_value(kind).unwrap();
        let report = &value[name.as_str().unwrap()];
        assert_eq!(report["source_state"], json!(expected));
        assert_eq!(report["read_complete"], true);
        assert_eq!(value["native_sources"][0]["state"], json!(expected));
        assert!(!report["limitations"].as_array().unwrap().is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn compiled_native_integer_counts_remain_exact_and_independent_from_bounded_report_details() {
    let mut case =
        compilation_definition_evidence_cases().into_iter().find(|case| case.name == "native_large_count").unwrap();
    let TelemetryRecord::Operational(template) = case.current.1.remove(0) else { panic!() };
    let rows = (0..7)
        .map(|index| {
            let mut row = template.clone();
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlQueryCompilation(native),
            )) = &mut row.body
            else {
                panic!()
            };
            native.identity.query_id = (index + 1).to_string();
            row.key = native.key().unwrap();
            TelemetryRecord::Operational(row)
        })
        .collect::<Vec<_>>();
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut case.current.0.observation else { panic!() };
    header.records = 7;
    header.sources[0].records = 7;
    let mut fixture = LocalCaptureFixture::snapshot(case.current.0, rows).await;
    drop(fixture.outbox.take());
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server(&fixture, calls.clone());
    let (error, value) = analyze(
        &server,
        &fixture.manifest.capture.observation_id,
        LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Compilation),
    )
    .await;
    assert!(!error, "{value}");
    let report = &value["compilation"];
    assert_eq!(value["native_rows"], 7);
    assert_eq!(value["observed_rows"], 7);
    assert_eq!(value["read_complete"], true);
    assert_eq!(report["entries_available"], 7);
    assert_eq!(report["entries_presented"], 5);
    assert_eq!(report["entries_omitted"], 2);
    assert_eq!(report["entries_limited"], true);
    assert!(report.to_string().contains("9007199254740993"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn compilation_retains_verified_bounded_sql_and_historical_incarnation_without_private_receipts() {
    for payload in ["available", "restricted", "unknown-namespace"] {
        let (mut source, mut rows) = culprit_workspace::fixture_admission::recorded::query_compilation_evidence();
        if payload == "unknown-namespace" {
            let CollectionTarget::Database(database) = &mut source.target else { panic!() };
            database.incarnation = None;
        }
        let namespace = source.query_store_namespace();
        let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlQueryCompilation(native),
        )) = &mut row.body
        else {
            panic!()
        };
        native.origin = StatementOrigin::Application;
        native.statement = if payload == "restricted" {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }
        } else {
            // End the first 512 characters exactly at a complete column name.
            let columns = (0..80).map(|index| format!("column_{index:03}")).collect::<Vec<_>>().join(",");
            DefinitionPayload::sql_with_grammar(
                &format!("SELECT {columns} FROM dbo.original_compile_input WHERE private_value='raw-literal-canary'"),
                culprit_portable_roster::builtin_roster()
                    .require(&culprit_portable_roster::engine_ids::MSSQL)
                    .unwrap()
                    .grammar(),
            )
        };
        let query_id = native.identity.query_id.clone();
        let initial = native.identity.qualifiers["initial_compile_at"].clone();
        row.key = native.key().unwrap();
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Compilation),
        )
        .await;
        assert!(!error, "{payload}: {value}");
        assert_eq!(value["historical_context"], true);
        let entry = &value["compilation"]["entries"][0];
        assert_eq!(entry["historical_native_identity"]["database_namespace"], json!(namespace));
        assert_eq!(entry["historical_native_identity"]["query_id"], query_id);
        assert_eq!(entry["historical_native_identity"]["context_settings_id"], "5");
        assert_eq!(entry["historical_native_identity"]["initial_compile_at"], initial);
        assert_eq!(entry["statement"]["binding"], "captured");
        assert_eq!(entry["statement"]["origin"], json!(StatementOrigin::Application));
        assert!(entry["statement"].get("definition").is_none());
        if payload == "restricted" {
            assert!(entry["statement"]["preview"].is_null());
            assert_eq!(entry["statement"]["unavailable"], json!(PayloadUnavailable::Restricted));
            assert!(entry["statement"]["unavailable_explanation"].is_string());
        } else {
            assert!(entry["statement"]["preview"].as_str().unwrap().starts_with("SELECT"));
            assert!(entry["statement"]["preview"].as_str().unwrap().ends_with("column_045"));
            assert_eq!(entry["statement"]["preview"].as_str().unwrap().chars().count(), 512);
            assert_eq!(entry["statement"]["preview_truncated"], true);
            assert!(entry["statement"]["unavailable"].is_null());
        }
        let text = value.to_string();
        assert!(!text.contains("raw-literal-canary"));
        assert!(!text.contains("payload_sha256") && !text.contains("manifest_sha256"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn failed_or_unconfirmed_completed_snapshots_never_fall_back_to_a_saved_derived_report() {
    for failure in ["tampered", "unconfirmed"] {
        let (source, rows) = performance_counter_evidence(PerformanceCounterCase::Exact);
        let shutdown = if failure == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent };
        let mut fixture = LocalCaptureFixture::with_shutdown(source, rows, shutdown).await;
        if failure == "tampered" {
            let path = fixture.capture_directory.join(&fixture.manifest.files[0].file);
            let before = std::fs::read_to_string(&path).unwrap();
            let after = before.replace("9007199254740993", "9007199254740994");
            assert_ne!(before, after);
            std::fs::write(path, after).unwrap();
        }
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
            ),
        )
        .await;
        assert!(error, "{failure}: {value}");
        assert!(value.get("performance_counters").is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn mysql_event_originals_reach_mcp_with_native_source_gaps_and_no_execution_inference() {
    use culprit_workspace::fixture_admission::recorded::mysql_events_evidence_cases;
    for (source, rows) in mysql_events_evidence_cases() {
        let native = source.observation.snapshot().unwrap().clone();
        let coverage = native.sources[0].clone();
        let last_started = rows.first().map(|row| {
            let TelemetryRecord::Operational(row) = row else { panic!() };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                culprit_core::facts::MysqlFact::MysqlScheduledEvent(event),
            )) = &row.body
            else {
                panic!()
            };
            assert_eq!(row.source, "mysql-scheduled-events");
            event.last_started_without_offset.clone()
        });
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        assert_eq!(fixture.manifest.status, CollectionStatus::Complete);
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = culprit_model::i18n::scope_async(
            "fr",
            analyze(&server, &fixture.manifest.capture.observation_id, LocalCaptureAnalysisKind::Jobs),
        )
        .await;
        assert!(!error, "{value}");
        assert_eq!(value["analysis"], "jobs");
        assert_eq!(value["historical_context"], true);
        assert_eq!(value["native_rows"], native.records);
        assert_eq!(value["observed_rows"], native.records);
        assert_eq!(value["read_complete"], true);
        assert_eq!(value["native_sources"][0]["state"], json!(coverage.state));
        assert_eq!(value["native_sources"][0]["complete_scope"], coverage.complete_scope);
        assert_eq!(value["native_sources"][0]["error_code"], json!(coverage.error_code));
        assert_eq!(value["original_read_bounds"], json!({"from":native.observed_from,"until":native.observed_until}));
        assert_eq!(value["local_verification_bytes"], fixture.original_bytes());
        let report = &value["jobs"];
        assert_eq!(report["title"], culprit_model::i18n::scope("en", || culprit_model::t!("view.mysql_events.title")));
        assert_eq!(report["entries_available"], native.records);
        assert_eq!(report["entries_presented"], native.records);
        assert_eq!(report["entries_omitted"], 0);
        assert_eq!(report["entries_limited"], false);
        assert_eq!(report["coverage"]["status"], json!(coverage.state));
        let measured = (coverage.state != SourceState::Unavailable).then_some(native.records);
        assert_eq!(report["coverage"]["observed_rows"], json!(measured));
        assert_eq!(report["coverage"]["provenance"]["taken_at"], native.observed_until);
        assert!(report["coverage"]["provenance"]["database"].is_null());
        assert_eq!(value["collected_from"], fixture.manifest.started_at);
        if let Some(last_started) = last_started {
            let entries = report["entries"].as_array().unwrap();
            assert_eq!(entries.len(), 1);
            let entry = &entries[0];
            assert_eq!(entry["kind"], "state");
            assert!(entry["job_id"].is_null());
            let words = &entry["entry"];
            assert_eq!(
                words["investigation"][0]["text"],
                culprit_model::i18n::scope("en", || culprit_model::t!("view.mysql_events.investigate"))
            );
            assert_eq!(
                words["verification"][0]["text"],
                culprit_model::i18n::scope("en", || culprit_model::t!("view.mysql_events.verify"))
            );
            assert!(entry.get("investigation").is_none() && entry.get("verify").is_none());
            let reference = entry["reference"].as_str().unwrap();
            assert_eq!(reference.len(), 64);
            assert!(reference.bytes().all(|byte| byte.is_ascii_hexdigit()));
            let last = entry["metrics"]
                .as_array()
                .unwrap()
                .iter()
                .find(|metric| metric["key"] == "view.mysql_events.field.last_started")
                .unwrap();
            let expected = last_started
                .unwrap_or_else(|| culprit_model::i18n::scope("en", || culprit_model::t!("view.mysql_events.unknown")));
            assert_eq!(last["text"], expected);
            for unavailable in ["succeeded", "duration_ms", "current_worker"] {
                assert!(entry.get(unavailable).is_none());
            }
        } else {
            assert!(report["entries"].as_array().unwrap().is_empty());
        }
        let text = value.to_string();
        for private in [
            "EVENT_DEFINITION",
            "DEFINER",
            "native_payload_sha256",
            "manifest_sha256",
            "source_sha256",
            "payload_sha256",
            "qualifiers",
            "fixture.invalid",
            "query_id",
        ] {
            assert!(!text.contains(private), "{private}");
        }
        assert!(text.len() <= 64 * 1024);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let (error, again) =
            analyze(&server, &fixture.manifest.capture.observation_id, LocalCaptureAnalysisKind::Jobs).await;
        assert!(!error);
        assert_eq!(again, value, "stable exact original capture reference");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn selected_database_counters_reach_the_existing_mcp_analysis_without_native_work_or_proof_disclosure() {
    use culprit_workspace::fixture_admission::cases::DatabasePerformanceCounterCase as Case;
    use culprit_workspace::fixture_admission::recorded::database_performance_counter_evidence;
    for case in Case::ALL {
        let (source, rows) = database_performance_counter_evidence(case);
        let expected = source.observation.snapshot().unwrap().sources[0].state;
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
            ),
        )
        .await;
        assert!(!error, "{value}");
        let report = &value["performance_counters"];
        assert_eq!(report["database"], "shop");
        assert_eq!(report["native_database_id"], "7");
        assert_eq!(report["source_state"], json!(expected));
        assert_eq!(report["read_complete"], true);
        if case != Case::Denied {
            assert!(report["entries"].as_array().unwrap().iter().all(|row| row["scope"] == "database"));
        }
        let public = value.to_string();
        for private in [
            "private-database-guid-canary",
            "private-fork-guid-canary",
            "private-file-guid-canary",
            "private-process-canary",
            "private-machine-canary",
            "private-member-canary",
            "manifest_sha256",
            "qualifiers",
        ] {
            assert!(!public.contains(private), "{private}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let (error, again) = analyze(
            &server,
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PerformanceCounters,
            ),
        )
        .await;
        assert!(!error);
        assert_eq!(again, value);
    }
}

#[tokio::test]
async fn canonical_file_census_summary_reaches_bounded_local_mcp_with_no_native_factory_or_extra_original_read() {
    use culprit_workspace::fixture_admission::cases::StorageCase;
    use culprit_workspace::fixture_admission::recorded::storage_evidence;
    for case in [
        StorageCase::FileCensusLarge,
        StorageCase::FileCensusPartial,
        StorageCase::FileCensusDenied,
        StorageCase::FileCensusLogDenied,
    ] {
        let (source, rows) = storage_evidence(case);
        let read = StorageRead::from_source(
            &source,
            rows.iter().map(|row| {
                let TelemetryRecord::Operational(row) = row else { unreachable!() };
                row
            }),
            true,
        )
        .unwrap();
        let expected = culprit_mssql::resources::space::report::explain(&read).unwrap();
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = server(&fixture, calls.clone());
        let (error, value) =
            analyze(&server, &fixture.manifest.capture.observation_id, LocalCaptureAnalysisKind::Storage).await;
        assert!(!error, "{case:?}: {value}");
        assert_eq!(value["storage"]["file_summary"], serde_json::to_value(&expected.file_summary).unwrap());
        assert!(value["storage"]["entries"].as_array().unwrap().len() <= 5);
        assert_eq!(value["local_verification_bytes"], fixture.original_bytes());
        assert_eq!(value["historical_context"], true);
        for private in ["fixture.invalid", "file_guid", "manifest_sha256", "payload_sha256"] {
            assert!(!value.to_string().contains(private), "{private}");
        }
        assert!(value.to_string().len() < 64 * 1024);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn stats_jobs_local_original_and_waits_keep_service_state_without_native_private_metrics() {
    check_job_history(AgentAccess::Stats).await;
}

#[tokio::test]
async fn query_jobs_keep_exact_original_references_without_private_metrics() {
    check_job_history(AgentAccess::Query).await;
}

async fn check_job_history(access: AgentAccess) {
    use culprit_workspace::fixture_admission::{cases::MssqlAgentJobsCase, recorded::mssql_agent_jobs_evidence};

    let (source, records) = mssql_agent_jobs_evidence(MssqlAgentJobsCase::Failed);
    let rows = records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("Agent originals") };
            row.clone()
        })
        .collect::<Vec<_>>();
    let history_key = rows
        .iter()
        .find(|row| {
            matches!(
                &row.body,
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlAgentHistory(_)
                ))
            )
        })
        .unwrap()
        .key
        .clone();
    let mut fixture = LocalCaptureFixture::snapshot(source.clone(), records).await;
    drop(fixture.outbox.take());
    let receipt = fixture.original_reference();
    let raw_reference = format!(
        "local-snapshot-entry:{}:{}:{}:{history_key}",
        receipt.manifest_sha256.as_str(),
        receipt.source_scope_id,
        receipt.capture.observation_id,
    );
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let native_calls = Arc::new(AtomicUsize::new(0));
    let (server, workspace) = server_and_workspace(&fixture, native_calls.clone(), Arc::new(roster), access);
    let digest = digest(raw_reference.as_bytes());
    let observation = receipt.capture.observation_id.clone();
    if access == AgentAccess::Stats {
        let (denied, restricted) = analyze(&server, &observation, LocalCaptureAnalysisKind::SessionCensus).await;
        assert!(denied);
        assert_eq!(restricted["error"]["code"], "permission_denied");
    }
    let (error, local) = analyze(&server, &observation, LocalCaptureAnalysisKind::Jobs).await;
    assert!(!error, "{local}");
    let header = source.observation.snapshot().unwrap();
    assert_eq!(local["original_read_bounds"], json!({ "from": header.observed_from, "until": header.observed_until }));
    assert_eq!(local["collected_from"], fixture.manifest.started_at);
    let jobs = &local["jobs"];
    assert_eq!(jobs["coverage"]["provenance"]["taken_at"], header.observed_until);
    let original_entries = jobs["entries"].as_array().unwrap();
    let original_history = original_entries.iter().find(|entry| entry["reference"] == digest).unwrap();
    assert_eq!(original_history["kind"], "retained-step");
    assert_eq!(original_history["state"], "failed");
    assert!(original_history["occurred_at"].is_null());
    assert_eq!(original_history["entry"]["verification"].as_array().unwrap().len(), 1);
    assert_public_agent_metrics(original_entries);

    let mut report: culprit_core::Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    report.snapshot.identity = None;
    report.rebind_section_provenance();
    report
        .snapshot
        .set_jobs_fact(Some(culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap()))
        .unwrap();
    culprit_workspace::reports::save_for_connection(&workspace, "local-evidence", &report).unwrap();
    let args = json!({"connection": "local-evidence", "report_id": report.snapshot.id});
    let reply = server.handle("jobs-review", "waits", args.as_object().unwrap().clone()).await;
    let live: serde_json::Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
    assert_ne!(reply.is_error, Some(true), "{live}");
    let section = &live["job_section"];
    let live_rows = section["rows"].as_array().unwrap();
    assert_public_agent_metrics(live_rows);
    assert!(section["header"]["provenance"]["database"].is_null());
    assert_eq!(section["header"]["provenance"]["taken_at"], header.observed_until);
    assert!(live_rows.iter().any(|row| row["observation_key"] == history_key && row["occurred_at"].is_null()));
    assert_eq!(native_calls.load(Ordering::SeqCst), 0);
}

fn assert_public_agent_metrics(rows: &[serde_json::Value]) {
    let metrics = rows.iter().flat_map(|row| row["metrics"].as_array().unwrap().iter()).collect::<Vec<_>>();
    assert!(
        metrics
            .iter()
            .any(|metric| metric["key"] == "view.mssql_agent_jobs.field.service_status" && metric["text"] == "4")
    );
    assert!(
        metrics
            .iter()
            .any(|metric| metric["key"] == "view.mssql_agent_jobs.field.duration" && metric["text"] == "250101")
    );
    assert!(metrics.iter().all(|metric| !matches!(
        metric["key"].as_str(),
        Some(
            "view.mssql_agent_jobs.field.reported_server"
                | "view.mssql_agent_jobs.field.history_id"
                | "view.mssql_agent_jobs.field.agent_session"
        )
    )));
    assert!(!json!(rows).to_string().contains("private-recorded-server"));
}

#[derive(Clone, Copy, Debug)]
enum JobsAuthorityChange {
    RevokeBeforeReading,
    ChangeRouteBeforeReading,
    RevokeAfterVerification,
}

struct ChangingJobsAuthority {
    change: JobsAuthorityChange,
    workspace: Arc<Workspace>,
    reader: OutboxCaptureReader,
    attempted_reads: Arc<AtomicUsize>,
    verified_reads: Arc<AtomicUsize>,
}

impl LocalCaptureReader for ChangingJobsAuthority {
    fn timeout(&self) -> std::time::Duration {
        self.reader.timeout()
    }

    fn analyze<'a>(&'a self, request: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
        self.reader.analyze(request)
    }

    fn list_scoped_observation_ids<'a>(&'a self, scope: AuthorizedLocalCaptureScope) -> LocalCaptureIdsTask<'a> {
        self.reader.list_scoped_observation_ids(scope)
    }

    fn analyze_authorized<'a>(&'a self, request: AuthorizedLocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
        Box::pin(async move {
            self.attempted_reads.fetch_add(1, Ordering::SeqCst);
            let revoke = || self.workspace.set_agent_access("local-evidence", AgentAccess::Off);
            match self.change {
                JobsAuthorityChange::RevokeBeforeReading => {
                    revoke()?;
                }
                JobsAuthorityChange::ChangeRouteBeforeReading => {
                    self.workspace
                        .connections()
                        .set_environment("local-evidence", culprit_model::Environment::Production)?;
                }
                JobsAuthorityChange::RevokeAfterVerification => {}
            }
            let result = self.reader.analyze_authorized(request).await;
            if matches!(self.change, JobsAuthorityChange::RevokeAfterVerification) {
                assert!(result.is_ok(), "{:?}", result.as_ref().err());
                self.verified_reads.fetch_add(1, Ordering::SeqCst);
                revoke()?;
            } else {
                // This assertion observes the real reader before MCP can conceal an artifact error.
                assert!(result.as_ref().is_err_and(culprit_workspace::capture_scope_denied));
            }
            result
        })
    }
}

#[tokio::test]
async fn jobs_refuses_changed_saved_authority_before_the_body_and_rechecks_after_verification() {
    use culprit_workspace::fixture_admission::{cases::MysqlEventsCase, recorded::mysql_events_evidence};

    for change in [
        JobsAuthorityChange::RevokeBeforeReading,
        JobsAuthorityChange::ChangeRouteBeforeReading,
        JobsAuthorityChange::RevokeAfterVerification,
    ] {
        let (source, rows) = mysql_events_evidence(MysqlEventsCase::Enabled);
        let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
        drop(fixture.outbox.take());
        let calls = Arc::new(AtomicUsize::new(0));
        let roster =
            Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap());
        let (server, workspace) = server_and_workspace(&fixture, calls.clone(), roster.clone(), AgentAccess::Stats);
        let id = fixture.manifest.capture.observation_id.as_str();
        assert!(!analyze(&server, id, LocalCaptureAnalysisKind::Jobs).await.0);
        let after = matches!(change, JobsAuthorityChange::RevokeAfterVerification);
        if !after {
            let body =
                fixture.manifest.files.iter().find(|file| file.stream == TelemetryStream::OperationalSamples).unwrap();
            std::fs::remove_file(fixture.capture_directory.join(&body.file)).unwrap();
            let (error, missing_body) = analyze(&server, id, LocalCaptureAnalysisKind::Jobs).await;
            assert!(error, "{missing_body}");
        }
        let reader =
            OutboxCaptureReader::directory(fixture.directory.clone(), CompletedCaptureBudget::default(), roster)
                .unwrap();
        let attempted_reads = Arc::new(AtomicUsize::new(0));
        let verified_reads = Arc::new(AtomicUsize::new(0));
        let raced = server.clone().with_local_captures(Arc::new(ChangingJobsAuthority {
            change,
            workspace: workspace.clone(),
            reader,
            attempted_reads: attempted_reads.clone(),
            verified_reads: verified_reads.clone(),
        }));
        let refused = analyze(&raced, id, LocalCaptureAnalysisKind::Jobs).await;
        assert!(refused.0, "{change:?}: {}", refused.1);
        assert_eq!(attempted_reads.load(Ordering::SeqCst), 1, "{change:?}");
        assert_eq!(verified_reads.load(Ordering::SeqCst), usize::from(after), "{change:?}");
        workspace.set_agent_access("local-evidence", AgentAccess::Off).unwrap();
        assert_eq!(refused, analyze(&server, id, LocalCaptureAnalysisKind::Jobs).await, "{change:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
