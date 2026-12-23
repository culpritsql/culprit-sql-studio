use super::*;
use crate::reports::fixtures::ReportFixture;
use culprit_model::i18n::ReportText;
use culprit_model::{format, resources::Signal};
use culprit_model::{resources::SignalUnit, waits::SignalScope};

#[test]
fn wait_sample_distinguishes_untimed_rows_from_measured_zero() {
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine).unwrap();
    let sample = WaitSample {
        engine,
        taken_at: "2026-03-01T10:00:00Z".into(),
        seconds: 1.0,
        method: "fixture".into(),
        total_ms: 20.0,
        categories: [("IO", None), ("Lock", Some(0.0)), ("Latch", Some(20.0))]
            .into_iter()
            .map(|(category, wait_ms)| culprit_core::WaitStat {
                mechanism: None,
                category: category.into(),
                wait_type: None,
                wait_ms,
                tasks: Some(1.0),
            })
            .collect(),
        signals: vec![],
        active_sessions: None,
        notes: vec![],
    };
    let live = LiveSample::new(&sample, owner).unwrap();
    let reply = live.compact_json();
    let local = live.local_json("sampled");
    assert_eq!(local["sample"]["taken_at"], reply["taken_at"]);
    assert!(local["sample"]["categories"][0]["wait_ms"].is_null());
    assert_eq!(local["sample"]["categories"][1]["wait_ms"], 0.0);
    let foreign = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    assert!(LiveSample::new(&sample, foreign).is_err());
    assert_eq!(reply["taken_at"], sample.taken_at);
    let categories = reply["categories"].as_array().unwrap();
    assert_eq!(categories.len(), 3);
    assert_eq!(categories[0]["time"], json!(format::duration(20.0)));
    assert_eq!(categories[0]["share"], json!(format::percent(1.0)));
    assert_eq!(categories[1]["time"], json!(format::duration(0.0)));
    assert_eq!(categories[1]["share"], json!(format::percent(0.0)));
    assert_eq!(categories[2].get("time"), Some(&Value::Null));
    assert_eq!(categories[2].get("share"), Some(&Value::Null));
}

#[test]
fn live_sample_compact_json_with_withholds_method_notes_and_untranslatable_signals_on_redacted_policy() {
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine).unwrap();
    let sample = WaitSample {
        engine,
        taken_at: "2026-03-01T10:00:00Z".into(),
        seconds: 5.0,
        method: "raw-method-canary".into(),
        total_ms: 20.0,
        categories: vec![
            culprit_core::WaitStat {
                mechanism: None,
                category: "raw-category-canary".into(),
                wait_type: Some("raw-wait-canary".into()),
                wait_ms: Some(11.25),
                tasks: Some(5.0),
            },
            culprit_core::WaitStat {
                mechanism: None,
                category: "Network".into(),
                wait_type: Some("ASYNC_NETWORK_IO".into()),
                wait_ms: Some(8.75),
                tasks: Some(1.0),
            },
        ],
        signals: vec![culprit_model::resources::Signal {
            key: "raw-signal-key-canary".into(),
            label: "raw-signal-label-canary".into(),
            value: 42.0,
            unit: SignalUnit::Percent,
            scope: SignalScope::Sampled,
            healthy: Some("raw-healthy-canary".into()),
            status: culprit_model::resources::SignalStatus::Good,
            measurement_scope: None,
            healthy_message: Some(culprit_model::i18n::Message::from("raw-signal-healthy-canary")),
            label_message: culprit_model::i18n::Message::from("raw-signal-label-canary"),
        }],
        active_sessions: Some(2.0),
        notes: vec!["raw-note-canary".into()],
    };
    let live = LiveSample::new(&sample, owner).unwrap();
    let granted = live.compact_json_with(granted_policy_for(owner));
    assert_eq!(granted["method"], "raw-method-canary");
    assert_eq!(granted["categories"][0]["top_wait"], "raw-wait-canary");
    let local = live.local_json("saved");
    assert!(!local.to_string().contains("canary"), "{local}");
    assert_eq!(local["sample"]["categories"][0]["wait_ms"], 11.25);
    assert_eq!(local["sample"]["categories"][0]["tasks"], 5.0);
    assert_eq!(local["sample"]["categories"][1]["wait_type"], "ASYNC_NETWORK_IO");
    assert_eq!(granted["notes"][0], "raw-note-canary");
    assert_eq!(granted["signals"][0]["key"], "raw-signal-key-canary");
    assert_eq!(granted["signals"][0]["label"], "raw-signal-label-canary");
    assert_eq!(granted["signals"][0]["healthy"], "raw-healthy-canary");

    let redacted = live.compact_json_with(SqlDisclosure::redacted(owner));
    for canary in [
        "raw-method-canary",
        "raw-note-canary",
        "raw-signal-label-canary",
        "raw-healthy-canary",
        "raw-signal-healthy-canary",
    ] {
        assert!(!redacted.to_string().contains(canary), "redacted LiveSample leaked `{canary}`: {redacted}");
    }
    assert_eq!(redacted["method"], "…");
    assert_eq!(live.compact_json(), redacted);
    assert!(!redacted.to_string().contains("canary"));
    assert_eq!(redacted["categories"][1]["top_wait"], "ASYNC_NETWORK_IO");
    assert_eq!(redacted["notes"][0], "…");
    assert_eq!(redacted["signals"][0]["key"], culprit_model::REDACTED_PLACEHOLDER);
    assert_eq!(redacted["signals"][0]["label"], "…");
    assert_eq!(redacted["signals"][0]["healthy"], "…");
    assert_eq!(redacted["signals"][0]["value"], 42.0);
}

#[test]
fn saved_waits_rank_the_original_application_queries_before_disclosure() {
    assert_saved_wait_ranking("SELECT * FROM sys.dm_exec_requests", false);
}

#[test]
fn catalog_text_in_an_unresolved_dynamic_command_cannot_remove_application_waits() {
    assert_saved_wait_ranking("EXEC sp_executesql N'SELECT * FROM sys.dm_exec_requests'", true);
}

fn assert_saved_wait_ranking(highest_wait_sql: &str, include_highest: bool) {
    let mut saved: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let cpu = |ms| culprit_core::WaitStat {
        mechanism: None,
        category: "CPU".into(),
        wait_type: Some("CPU".into()),
        wait_ms: Some(ms),
        tasks: None,
    };
    saved.snapshot.waits = vec![cpu(1_000.0)];
    let queries = &mut saved.snapshot.workload.as_mut().unwrap().queries;
    for query in &mut *queries {
        query.waits.clear();
    }
    for (query, (sql, ms)) in queries.iter_mut().zip([
        ("SELECT * FROM shop.orders WHERE note = 'private-waits-a'", 100.0),
        (highest_wait_sql, 700.0),
        ("SELECT * FROM shop.orders WHERE note = 'private-waits-b'", 200.0),
    ]) {
        query.text = sql.into();
        query.waits.push(cpu(ms));
    }
    let mut expected = vec![(queries[2].id.clone(), 200.0), (queries[0].id.clone(), 100.0)];
    if include_highest {
        expected.insert(0, (queries[1].id.clone(), 700.0));
    }
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::resolve_report(&saved, &roster).unwrap();
    let owner = admitted.snapshot().engine();
    let ranking =
        |waits: &WaitsReport| waits.categories[0].queries.iter().map(|q| (q.id.clone(), q.wait_ms)).collect::<Vec<_>>();
    assert_eq!(ranking(&admitted.snapshot().waits().unwrap()), expected);
    for policy in [granted_policy_for(owner), SqlDisclosure::redacted(owner)] {
        let rows = with_retained(&admitted, policy, |view| Ok(view.rows(200).unwrap())).unwrap();
        assert_eq!(ranking(&rows), expected);
        let compact = report_in(&admitted, policy).unwrap();
        let actual = compact["categories"][0]["queries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| (q["id"].as_str().unwrap().to_owned(), q["recorded_ms"].as_f64().unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
        for body in [json!(rows), compact] {
            let serialized = body.to_string();
            assert_eq!(serialized.contains("private-waits-b"), policy.allows_original());
            assert_eq!(serialized.contains("sys.dm_exec_requests"), include_highest && policy.allows_original());
        }
    }
}

#[test]
fn admitted_waits_keep_the_saved_connection_and_source() {
    let saved: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::resolve_report(&saved, &roster).unwrap();
    let snapshot = admitted.snapshot();
    let waits = snapshot.waits().unwrap();
    let source = waits.source.clone();
    let reply = report_in(&admitted, SqlDisclosure::redacted(snapshot.engine())).unwrap();
    assert_eq!(reply["connection"], "mssql-demo");
    assert_eq!(reply["source"], source);
    assert!(reply["categories"].is_array());
}

#[test]
fn saved_waits_report_withholds_untranslatable_signals_and_healthy_on_redacted_policy() {
    let mut saved: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let pressure = saved.snapshot.pressure.as_mut().expect("demo report has pressure");
    pressure.signals.push(culprit_model::resources::Signal {
        key: "custom-canary".into(),
        label: "raw-saved-signal-label-canary".into(),
        value: 73.5,
        unit: SignalUnit::Percent,
        scope: SignalScope::Sampled,
        healthy: Some("raw-saved-healthy-canary".into()),
        status: culprit_model::resources::SignalStatus::Good,
        measurement_scope: None,
        healthy_message: Some(culprit_model::i18n::Message::from("raw-saved-signal-healthy-canary")),
        label_message: culprit_model::i18n::Message::from("raw-saved-signal-label-canary"),
    });
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::resolve_report(&saved, &roster).unwrap();
    let owner = admitted.snapshot().engine();
    let granted = report_in(&admitted, granted_policy_for(owner)).unwrap();
    let granted_sig = granted["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == "custom-canary")
        .expect("granted saved waits includes canary signal");
    assert_eq!(granted_sig["label"], "raw-saved-signal-label-canary");
    assert_eq!(granted_sig["healthy"], "raw-saved-healthy-canary");

    let redacted = report_in(&admitted, SqlDisclosure::redacted(owner)).unwrap();
    let redacted_sig = redacted["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["value"] == 73.5)
        .expect("redacted saved waits includes the original measurement");
    assert_eq!(redacted_sig["key"], culprit_model::REDACTED_PLACEHOLDER);
    assert!(!redacted.to_string().contains("custom-canary"));
    assert!(!redacted.to_string().contains("raw-saved-signal-label-canary"), "saved waits leaked label: {redacted}");
    assert!(!redacted.to_string().contains("raw-saved-signal-healthy-canary"));
    assert!(!redacted.to_string().contains("raw-saved-healthy-canary"), "saved waits leaked healthy: {redacted}");
    assert_eq!(redacted_sig["label"], "…");
    assert_eq!(redacted_sig["healthy"], "…");
    assert_eq!(redacted_sig["value"], 73.5);
}

#[test]
fn saved_waits_use_typed_statuses_and_measured_lag_without_opaque_labels() {
    use culprit_model::resources::{OpenTransaction, Replica, ReplicaRole};
    let marker = "private-pressure-marker";
    let mut saved: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let pressure = saved.snapshot.pressure.as_mut().unwrap();
    pressure.oldest_transaction = Some(OpenTransaction {
        session: marker.into(),
        state: Some(marker.into()),
        database: Some(marker.into()),
        program: Some(marker.into()),
        seconds: 45.0,
        ..Default::default()
    });
    let private = Replica {
        state: Some(marker.into()),
        database: Some(marker.into()),
        sync: Some(marker.into()),
        wal_status: Some(marker.into()),
        error: Some(marker.into()),
        lag_bytes: Some(128.0),
        ..Replica::new(marker, ReplicaRole::Replica)
    };
    let public = Replica {
        state: Some("SYNCHRONIZED".into()),
        sync: Some("SYNCHRONOUS_COMMIT".into()),
        lag_seconds: Some(17.0),
        ..Replica::new("secondary", ReplicaRole::Replica)
    };
    pressure.replicas = vec![private, public];
    let granted = render_granted_fixture_report(&saved).unwrap();
    assert_eq!(granted["oldest_open_transaction"]["state"], marker);
    assert_eq!(granted["replication"][0]["sync"], marker);
    assert_eq!(granted["replication"][0]["error"], marker);
    let redacted = render_redacted_fixture_report(&saved).unwrap();
    assert!(!redacted.to_string().contains(marker));
    assert_eq!(redacted["oldest_open_transaction"]["open_for"], format::duration(45_000.0));
    assert_eq!(redacted["replication"][0]["lag_bytes"], 128.0);
    assert_eq!(redacted["replication"][1]["state"], "SYNCHRONIZED");
    assert_eq!(redacted["replication"][1]["sync"], "SYNCHRONOUS_COMMIT");
    assert_eq!(redacted["replication"][1]["lag_seconds"], 17.0);
}

#[test]
fn participant_views_bound_entries_and_retain_task_identity_without_raw_payloads() {
    use crate::reports::mssql::{PageWaitExplanation, PageWaitReport};
    use culprit_core::telemetry::*;
    use culprit_model::{
        ActivityKey, NativeActivityIdentity,
        coverage::SourceState,
        identity::NativeIdentity,
        wait_resources::{ObservedWaitResource, WaitResourceKind},
    };
    use culprit_mssql_portable::reports::page_waits::PageWaitTaskReference;
    use culprit_mssql_portable::reports::task_space::{
        TaskAllocationActivity, TaskSpaceExplanation, TaskSpaceIdentity, TaskSpaceReport,
    };
    let mut data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let key = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "login-generation".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "request-generation".into() }),
        transaction: None,
    };
    data.put_native_fixture(culprit_core::NativeDetail::PageWaits(Box::new(PageWaitReport {
        source_state: Some(SourceState::Partial),
        source_reason: Some(culprit_model::i18n::ReportText::display_only("Native task visibility is partial.")),
        title: culprit_model::message!("view.page_waits.title").into(),
        summary: "Distinct task waits on one request.".into(),
        recorded_incident: None,
        limitations: vec![ReportText::display_only("Task addresses do not establish an owner.")],
        entries: (0..PARTICIPANT_ENTRIES + 2)
            .map(|index| PageWaitExplanation {
                recorded_request: None,
                observation_key: format!("exact-page-proof-{index}"),
                request_key: key.clone(),
                task: Some(PageWaitTaskReference {
                    task_address: format!("{index:016x}"),
                    execution_context_id: index as u32,
                }),
                resource: ObservedWaitResource {
                    kind: WaitResourceKind::MemoryPage,
                    native: NativeIdentity::new("5:1:42"),
                },
                title: "Observed task wait".into(),
                blocking: crate::reports::mssql::PageWaitBlockingParticipation::unavailable(),
                explanation: ReportText::display_only("Coordinator context is separate."),
                investigation: ReportText::display_only("Inspect qualified participants."),
                verify: ReportText::display_only("Compare representative load."),
            })
            .collect(),
    })));
    data.put_native_fixture(culprit_core::NativeDetail::TaskSpace(Box::new(TaskSpaceReport {
        source_state: None,
        source_reason: Some(culprit_model::i18n::ReportText::display_only("Source completeness is unknown.")),
        title: culprit_model::message!("view.task_space.title").into(),
        summary: ReportText::display_only("Native allocation classes remain separate."),
        limitations: vec![ReportText::display_only("No allocator or footprint established.")],
        entries: (0..PARTICIPANT_ENTRIES + 3)
            .map(|index| TaskSpaceExplanation {
                observation_key: format!("exact-task-proof-{index}"),
                task: TaskSpaceIdentity {
                    session_id: "42".into(),
                    request_id: "0".into(),
                    execution_context_id: index.to_string(),
                },
                activity: TaskAllocationActivity::InternalObjects,
                current_request: None,
                title: ReportText::display_only("Internal-object activity"),
                explanation: ReportText::display_only("No spilled operator established."),
                investigation: ReportText::display_only("Inspect retained actual operators."),
                verify: ReportText::display_only("Preserve native counter scope."),
            })
            .collect(),
    })));
    culprit_core::facts::mssql::set_page_waits(
        &mut data.snapshot,
        Some(PageWaitSnapshot {
            source: "private-raw-page-source-canary".into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: vec![],
        }),
    )
    .unwrap();
    culprit_core::facts::mssql::set_task_space(
        &mut data.snapshot,
        Some(TaskSpaceSnapshot {
            source: "private-raw-task-source-canary".into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: vec![],
        }),
    )
    .unwrap();
    let response = render_granted_fixture_report(&data).unwrap();
    for (name, count) in [("page_waits", PARTICIPANT_ENTRIES + 2), ("task_space", PARTICIPANT_ENTRIES + 3)] {
        assert_eq!(response[name]["entries_retained"], count);
        assert_eq!(response[name]["entries"].as_array().unwrap().len(), PARTICIPANT_ENTRIES);
        assert!(response["operations"].get(name).is_none());
    }
    let pages = &response["page_waits"];
    assert_eq!(pages["source_state"], "partial");
    assert_eq!(pages["source_reason"], "Native task visibility is partial.");
    for (index, entry) in pages["entries"].as_array().unwrap().iter().enumerate() {
        assert_eq!(entry["task"]["execution_context_id"], index);
        assert_eq!(entry["task"]["task_address"], format!("{index:016x}"));
        assert_eq!(entry["request_key"]["request"]["generation"], "request-generation");
        assert_eq!(entry["resource"]["native"]["id"], "5:1:42");
    }
    assert!(response["task_space"]["source_state"].is_null());
    assert_eq!(response["task_space"]["entries"][0]["activity"], "internal-objects");
    let text = serde_json::to_string(&response).unwrap();
    assert!(!text.contains("private-raw-page-source-canary"));
    assert!(!text.contains("private-raw-task-source-canary"));
}

#[test]
fn empty_participant_views_preserve_unknown_partial_and_unavailable_coverage() {
    use crate::reports::mssql::PageWaitReport;
    use culprit_model::coverage::SourceState;
    use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
    let mut data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    for state in [None, Some(SourceState::Partial), Some(SourceState::Unavailable), Some(SourceState::Empty)] {
        data.put_native_fixture(culprit_core::NativeDetail::PageWaits(Box::new(PageWaitReport {
            source_state: state,
            source_reason: Some(culprit_model::i18n::ReportText::display_only("Native scope qualification.")),
            title: culprit_model::message!("view.page_waits.title").into(),
            summary: "No retained page rows.".into(),
            recorded_incident: None,
            limitations: vec![ReportText::display_only("Missing task visibility is not zero.")],
            entries: vec![],
        })));
        data.put_native_fixture(culprit_core::NativeDetail::TaskSpace(Box::new(TaskSpaceReport {
            source_state: state,
            source_reason: Some(culprit_model::i18n::ReportText::display_only("Native counter qualification.")),
            title: culprit_model::message!("view.task_space.title").into(),
            summary: ReportText::display_only("No retained task rows."),
            limitations: vec![ReportText::display_only("Unknown counters are not zero.")],
            entries: vec![],
        })));
        let response = render_granted_fixture_report(&data).unwrap();
        for name in ["page_waits", "task_space"] {
            assert_eq!(response[name]["source_state"], serde_json::to_value(state).unwrap());
            assert_eq!(response[name]["entries_retained"], 0);
            assert_eq!(response[name]["entries"], json!([]));
            assert_eq!(response[name]["limitations"].as_array().unwrap().len(), 1);
        }
        assert_eq!(response["page_waits"]["source_reason"], "Native scope qualification.");
        assert_eq!(response["task_space"]["source_reason"], "Native counter qualification.");
    }
}

fn compilation_report_data(entries: usize) -> Report {
    use crate::reports::mssql::{CompilationExplanation, CompilationReport};
    use culprit_core::telemetry::*;
    use culprit_model::{
        Metric,
        identity::NativeQueryIdentity,
        key,
        plan::{DefinitionPayload, PayloadUnavailable},
        resources::CompilationMemory,
        t,
        time::ResetMarker,
        workload::StatementOrigin,
    };
    use culprit_mssql::query_store::compilation::MssqlQueryCompilation;
    let mut data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let source = "private-raw-compilation-source-canary";
    let observations = (0..entries)
        .map(|index| {
            let native = MssqlQueryCompilation {
                statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                origin: StatementOrigin::Unknown,
                identity: NativeQueryIdentity {
                    query_id: (index + 100).to_string(),
                    qualifiers: [
                        ("context_settings_id".into(), "5".into()),
                        ("object_id".into(), "1999".into()),
                        ("query_hash".into(), "0123456789ABCDEF".into()),
                        ("initial_compile_at".into(), "2020-01-01T06:00:00.1533333Z".into()),
                    ]
                    .into(),
                },
                compilations: "9007199254740993".into(),
                last_compile_at: "2020-01-01T11:59:00.1533333Z".into(),
                average_duration_us: 1500.5,
                timings: Default::default(),
                memory: Some(CompilationMemory {
                    average_kb: Some(2048.5),
                    last_kb: Some(0.0),
                    maximum_kb: Some(16384.0),
                }),
                seconds_since_first_compile: 21600,
                reset: ResetMarker::Unknown,
            };
            culprit_core::Observation::sample(
                source,
                native.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlQueryCompilation(Box::new(native)),
                )),
            )
        })
        .collect::<Vec<_>>();
    let explained = observations
        .iter()
        .map(|row| {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlQueryCompilation(native),
            )) = &row.body
            else {
                panic!()
            };
            CompilationExplanation {
                statement: None,
                observation_key: row.key.clone(),
                identity: native.identity.clone(),
                title: t!("view.compilation.entry.title", query = &native.identity.query_id),
                explanation: culprit_model::message!("view.compilation.entry.multiple", count = &native.compilations)
                    .into(),
                metrics: vec![
                    Metric::said_text(key!("view.compilation.metric.count"), native.compilations.clone()),
                    Metric::said_text(key!("common.metric.compile_memory_last"), "0 KiB"),
                    Metric::said_text(key!("common.metric.compile_memory_maximum"), "16384 KiB"),
                ],
                investigation: culprit_model::message!("view.compilation.investigate.multiple").into(),
                verify: culprit_model::message!("view.compilation.verify").into(),
            }
        })
        .collect();
    let raw = CompilationSnapshot {
        context: None,
        source: source.into(),
        observed_from: "2026-11-13T10:00:00Z".into(),
        observed_until: "2026-11-13T10:00:01Z".into(),
        observations,
    };
    assert!(raw.is_valid());
    culprit_core::facts::mssql::set_query_compilation(&mut data.snapshot, Some(raw)).unwrap();
    data.snapshot.workload.as_mut().unwrap().queries[0].text =
        "SELECT private_value FROM compilation_sql_body_canary".into();
    data.put_native_fixture(culprit_core::NativeDetail::QueryCompilation(Box::new(CompilationReport {
        definition_read: None,
        comparison: None,
        source_state: None,
        source_reason: Some(culprit_model::i18n::ReportText::display_only("native visibility was not qualified")),
        title: culprit_model::message!("view.compilation.title").into(),
        summary: t!("view.compilation.summary.entries", n = entries, count = entries.to_string()),
        limitations: vec![
            culprit_model::message!("view.compilation.limit.source_unknown").into(),
            culprit_model::message!("check.planning_time.caveat.compile_memory").into(),
        ],
        entries: explained,
    })));
    data
}

#[test]
fn compilation_output_bounds_entries_preserves_exact_metrics_and_omits_raw_native_and_sql_bodies() {
    let data = compilation_report_data(COMPILATION_ENTRIES + 3);
    let original = data.sections.query_compilation().unwrap();
    let response = render_granted_fixture_report(&data).unwrap();
    let compilation = &response["query_compilation"];
    assert_eq!(compilation["entries_retained"], original.entries.len());
    assert_eq!(compilation["entries"].as_array().unwrap().len(), COMPILATION_ENTRIES);
    assert_eq!(compilation["source_state"], Value::Null);
    assert_eq!(compilation["source_reason"], "native visibility was not qualified");
    assert_eq!(compilation["limitations"], serde_json::to_value(&original.limitations).unwrap());
    for (index, entry) in compilation["entries"].as_array().unwrap().iter().enumerate() {
        assert_eq!(entry, &serde_json::to_value(&original.entries[index]).unwrap());
        let metrics = entry["metrics"].as_array().unwrap();
        assert_eq!(
            metrics.iter().find(|metric| metric["key"] == "view.compilation.metric.count").unwrap()["text"],
            "9007199254740993"
        );
        assert_eq!(
            metrics.iter().find(|metric| metric["key"] == "common.metric.compile_memory_last").unwrap()["text"],
            "0 KiB"
        );
        assert!(entry.get("fact").is_none() && entry.get("observations").is_none());
        assert!(entry.get("memory_owner").is_none() && entry.get("current_memory").is_none());
    }
    assert!(response["operations"].get("query_compilation").is_none());
    let body = serde_json::to_string(compilation).unwrap();
    assert!(!body.contains("private-raw-compilation-source-canary"));
    assert!(!body.contains("compilation_sql_body_canary"));
    assert!(!body.contains("average_duration_us") && !body.contains("seconds_since_first_compile"));
    assert!(body.len() < 20_000);
}

#[test]
fn native_compilation_preview_requires_its_query_grant() {
    use crate::reports::mssql::QueryStoreStatementExplanation;
    use culprit_model::disclosure::QueryAccess;
    use culprit_model::workload::StatementOrigin;
    use culprit_mssql_portable::reports::compilation::QueryStoreStatementBinding;

    struct QueryGrant;
    impl QueryAccess for QueryGrant {
        fn allows_original_sql(&self, owner: &culprit_model::EngineId) -> bool {
            owner == &culprit_portable_roster::engine_ids::MSSQL
        }
    }

    let mut data = compilation_report_data(1);
    let sql_prefix = "SELECT * FROM orders WHERE token = 'private-compiled-value";
    data.edit_fixture(
        |s| match s {
            culprit_core::ReportSection::Native {
                detail: culprit_core::NativeDetail::QueryCompilation(value), ..
            } => Some(value),
            _ => None,
        },
        |compilation| {
            let entry = &mut compilation.entries[0];

            entry.statement = Some(Box::new(QueryStoreStatementExplanation {
                binding: QueryStoreStatementBinding::Matched,
                definition: None,
                origin: StatementOrigin::Application,
                monitoring_template_id: None,
                preview: Some(sql_prefix.into()),
                preview_truncated: true,
                unavailable: None,
                unavailable_explanation: None,
                explanation: "Recorded definition".into(),
            }));
        },
    );
    let roster = culprit_portable_roster::builtin_roster();
    let report = crate::resolve_report(&data, &roster).unwrap();
    let engine = report.snapshot().engine();
    let stats = report_in(&report, SqlDisclosure::redacted(engine)).unwrap();
    let query = report_in(&report, SqlDisclosure::at_publication(engine, &QueryGrant)).unwrap();
    let stats = &stats["query_compilation"]["entries"][0];
    let mut query = query["query_compilation"]["entries"][0].clone();
    assert_eq!(query["statement"]["preview"], sql_prefix);
    assert!(stats["statement"]["preview"].is_null());
    assert_ne!(stats["observation_key"], query["observation_key"]);
    assert_ne!(stats["identity"]["qualifiers"], query["identity"]["qualifiers"]);
    assert_eq!(stats["identity"]["query_id"], query["identity"]["query_id"]);
    assert_eq!(stats["statement"]["explanation"], "…");
    assert_eq!(query["statement"]["explanation"], "Recorded definition");
    query["statement"]["preview"] = Value::Null;
    query["statement"]["explanation"] = stats["statement"]["explanation"].clone();
    query["observation_key"] = stats["observation_key"].clone();
    query["identity"]["qualifiers"] = stats["identity"]["qualifiers"].clone();
    assert_eq!(query, *stats);
}

#[test]
fn compact_compilation_output_preserves_empty_partial_and_unavailable_source_qualifications() {
    for state in [
        culprit_model::coverage::SourceState::Empty,
        culprit_model::coverage::SourceState::Partial,
        culprit_model::coverage::SourceState::Unavailable,
    ] {
        let mut data = compilation_report_data(0);
        let mut original = data.sections.query_compilation().unwrap().clone();
        original.source_state = Some(state);
        data.put_native_fixture(culprit_core::NativeDetail::QueryCompilation(Box::new(original)));
        let response = render_granted_fixture_report(&data).unwrap();
        let compilation = &response["query_compilation"];
        assert_eq!(compilation["source_state"], serde_json::to_value(state).unwrap());
        assert_eq!(compilation["source_reason"], "native visibility was not qualified");
        assert_eq!(compilation["entries_retained"], 0);
        assert_eq!(compilation["entries"], json!([]));
        assert!(response["operations"].get("query_compilation").is_none());
    }
}

#[test]
fn compilation_comparisons_are_bounded_exact_and_do_not_repeat_the_original_native_namespace() {
    use culprit_model::identity::{DatabaseIdentity, ScanReference};
    use culprit_mssql_portable::reports::compilation::{
        CompilationChange, CompilationComparisonIssue, CompilationComparisonReport,
    };
    let mut data = compilation_report_data(COMPILATION_ENTRIES + 3);
    let mut database = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "db",
        "private-prior-native-host",
        1433,
        None,
    );
    database.incarnation = Some("private-prior-native-incarnation".into());
    data.edit_fixture(
        |s| match s {
            culprit_core::ReportSection::Native {
                detail: culprit_core::NativeDetail::QueryCompilation(value), ..
            } => Some(value),
            _ => None,
        },
        |compilation| {
            compilation.comparison = Some(CompilationComparisonReport {
                baseline: Some(ScanReference {
                    id: Some("original-scan-id".into()),
                    taken_at: "2026-11-13T09:59:00Z".into(),
                    database: Some(database),
                }),
                observed_from: Some("2026-11-13T09:59:00.000000001Z".into()),
                observed_until: Some("2026-11-13T10:00:01.000000002Z".into()),
                missing_before: 2,
                missing_after: 3,
                issues: vec![CompilationComparisonIssue::PartialRead, CompilationComparisonIssue::UnmatchedEntries],
                title: "Recorded compilation changes".into(),
                summary: "Present native entries compared; missing entries remain unknown.".into(),
                limitations: vec!["Counter changes do not measure interval duration or memory ownership.".into()],
                entries: compilation
                    .entries
                    .iter()
                    .map(|entry| CompilationChange {
                        observation_key: entry.observation_key.clone(),
                        baseline_observation_key: entry.observation_key.clone(),
                        identity: entry.identity.clone(),
                        compilations: "18446744073709551615".into(),
                        last_compile_at: "2026-11-13T10:00:00.000000001Z".into(),
                        explanation: "A native count change was recorded.".into(),
                        investigation: "Inspect the original native entries.".into(),
                        verify: "Compare naturally collected observations.".into(),
                    })
                    .collect(),
            });
        },
    );
    let response = render_granted_fixture_report(&data).unwrap();
    let output = &response["query_compilation"]["comparison"];
    assert_eq!(output["entries_retained"], COMPILATION_ENTRIES + 3);
    assert_eq!(output["entries"].as_array().unwrap().len(), COMPILATION_ENTRIES);
    assert_eq!(output["entries"][0]["compilations"], "18446744073709551615");
    assert_eq!(output["observed_until"], "2026-11-13T10:00:01.000000002Z");
    assert_eq!(output["missing_before"], 2);
    assert_eq!(output["missing_after"], 3);
    assert_eq!(output["issues"], json!(["partial-read", "unmatched-entries"]));
    assert_eq!(output["baseline"], json!({"id":"original-scan-id","taken_at":"2026-11-13T09:59:00Z"}));
    let body = serde_json::to_string(output).unwrap();
    for private in [
        "private-prior-native-host",
        "private-prior-native-incarnation",
        "private-raw-compilation-source-canary",
        "compilation_sql_body_canary",
    ] {
        assert!(!body.contains(private), "{private}");
    }
    assert!(body.len() < 20_000);
}

#[test]
fn cleanup_output_bounds_entries_and_tied_boundary_references_without_repeating_raw_context() {
    use culprit_core::telemetry::*;
    use culprit_model::{
        Metric, NativeActivityIdentity,
        cleanup_report::{CleanupBoundary, CleanupExplanation, CleanupMechanism, CleanupReference, CleanupReport},
        coverage::{SourceOutcome, SourceState},
        identity::NativeIdentity,
        plan::digest,
        t,
    };
    use culprit_mssql::operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction};
    use culprit_postgres_knowledge::retention::CleanupHorizon;
    let mut data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let references = (0..1000)
        .map(|index| CleanupReference {
            source: "native-retainer-source".into(),
            observation_key: digest(format!("native-holder-{index}").as_bytes()),
            identity: Some(NativeIdentity::new(format!("holder-{index}")).qualified("generation", "native-generation")),
        })
        .collect::<Vec<_>>();
    let entries = references
        .iter()
        .take(CLEANUP_ENTRIES + 3)
        .map(|reference| CleanupExplanation {
            reference: reference.clone(),
            mechanisms: vec![CleanupMechanism::ReplicationSlotHorizon],
            title: culprit_model::message!(
                "view.cleanup.retainer.title",
                name = reference.identity.as_ref().unwrap().id.as_str()
            )
            .into(),
            explanation: culprit_model::message!("view.cleanup.retainer.slot").into(),
            metrics: vec![
                Metric::text("Native transaction distance", "9007199254740993").keyed("native-distance:xmin"),
            ],
            investigation: culprit_model::message!("view.cleanup.retainer.investigate").into(),
            verify: culprit_model::message!("view.cleanup.retainer.verify").into(),
        })
        .collect::<Vec<_>>();
    data.put_shared_fixture(culprit_core::SharedDetail::Cleanup(Box::new(CleanupReport {
        sources: vec![SourceOutcome {
            source: culprit_model::SourceId::parse("native-retainer-source").expect("a valid source identifier"),
            state: SourceState::Partial,
            reason: Some(culprit_model::LocalizedText::raw("Native visibility remains partial.")),
        }],
        title: culprit_model::message!("view.cleanup.title").into(),
        summary: t!("view.cleanup.summary.entries", n = entries.len(), count = entries.len().to_string()),
        limitations: vec![
            culprit_model::message!("view.cleanup.limit.ownership").into(),
            culprit_model::message!("view.cleanup.limit.horizon_units").into(),
        ],
        boundaries: vec![CleanupBoundary {
            horizon: CleanupHorizon::Data,
            complete: false,
            oldest_observed: references,
        }],
        entries,
    })));
    culprit_core::facts::mssql::set_cleanups(
        &mut data.snapshot,
        vec![CleanupSnapshot {
            source: "private-cleanup-body-source-canary".into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: vec![culprit_core::Observation::sample(
                "private-cleanup-body-source-canary",
                "oldest-cleanup-transaction",
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCleanupHorizon(MssqlCleanupHorizon {
                        oldest_confirmed: Some(Box::new(MssqlCleanupTransaction {
                            session: NativeActivityIdentity {
                                id: "62".into(),
                                generation: "private-session-generation-canary".into(),
                            },
                            transaction: NativeActivityIdentity {
                                id: "42".into(),
                                generation: "2026-11-13T09:00:00.003".into(),
                            },
                            observed_time_without_offset: "2026-11-13T10:00:00.003".into(),
                            age_seconds: Some("3600".into()),
                            program: Some("private-cleanup-program-canary".into()),
                            native_status: None,
                            log_record_count: Some("1".into()),
                            log_bytes_used: None,
                            begin_lsn: None,
                            row_version_participant: false,
                            snapshot_isolation: None,
                            transaction_sequence_number: None,
                            versioning_age_seconds: None,
                        })),
                        oldest_unattributed_versioning: None,
                    }),
                )),
            )],
        }],
    );
    assert!(culprit_core::facts::mssql::cleanups(&data.snapshot).next().unwrap().is_valid());
    data.snapshot.workload.as_mut().unwrap().queries[0].text =
        "SELECT private_value FROM cleanup_sql_body_canary".into();
    let original = data.sections.cleanup().unwrap();
    let response = render_granted_fixture_report(&data).unwrap();
    let cleanup = &response["cleanup"];
    assert_eq!(cleanup["entries_retained"], CLEANUP_ENTRIES + 3);
    assert_eq!(cleanup["entries"].as_array().unwrap().len(), CLEANUP_ENTRIES);
    assert_eq!(cleanup["sources"], serde_json::to_value(&original.sources).unwrap());
    assert_eq!(cleanup["limitations"], serde_json::to_value(&original.limitations).unwrap());
    let boundary = &cleanup["boundaries"][0];
    assert_eq!(boundary["complete"], false);
    assert_eq!(boundary["oldest_observed_retained"], 1000);
    assert_eq!(boundary["oldest_observed"].as_array().unwrap().len(), CLEANUP_BOUNDARY_REFERENCES);
    assert_eq!(
        boundary["oldest_observed"][0],
        serde_json::to_value(&original.boundaries[0].oldest_observed[0]).unwrap()
    );
    for (index, entry) in cleanup["entries"].as_array().unwrap().iter().enumerate() {
        assert_eq!(entry, &serde_json::to_value(&original.entries[index]).unwrap());
        assert_eq!(entry["metrics"][0]["text"], "9007199254740993");
    }
    assert!(response["operations"].get("cleanup").is_none());
    for field in ["observations", "snapshot", "operations", "oldest_confirmed"] {
        assert!(cleanup.get(field).is_none(), "compact cleanup must omit the raw {field} container");
    }
    let compact = serde_json::to_string(cleanup).unwrap();
    for canary in [
        "private-cleanup-body-source-canary",
        "private-session-generation-canary",
        "private-cleanup-program-canary",
        "cleanup_sql_body_canary",
    ] {
        assert!(!compact.contains(canary), "compact cleanup must omit raw payload canary {canary}");
    }
    assert!(compact.len() < 20_000, "tied references must not expand compact output without a bound");
}

#[test]
fn compact_cleanup_preserves_empty_partial_and_unavailable_source_qualifications() {
    use culprit_model::{
        cleanup_report::CleanupReport,
        coverage::{SourceOutcome, SourceState},
        t,
    };
    for state in [SourceState::Partial, SourceState::Unavailable, SourceState::Empty] {
        let mut data: Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mssql-demo.report.json"
        )))
        .unwrap();
        data.put_shared_fixture(culprit_core::SharedDetail::Cleanup(Box::new(CleanupReport {
            sources: vec![SourceOutcome {
                source: culprit_model::SourceId::parse("explicit-native-cleanup-source")
                    .expect("a valid source identifier"),
                state,
                reason: Some(culprit_model::LocalizedText::raw("Native source qualification.")),
            }],
            title: culprit_model::message!("view.cleanup.title").into(),
            summary: t!("view.cleanup.summary.empty"),
            limitations: vec![culprit_model::message!("view.cleanup.limit.point").into()],
            boundaries: vec![],
            entries: vec![],
        })));
        let response = render_granted_fixture_report(&data).unwrap();
        let cleanup = &response["cleanup"];
        assert_eq!(cleanup["sources"], serde_json::to_value(&data.sections.cleanup().unwrap().sources).unwrap());
        assert_eq!(cleanup["sources"][0]["state"], serde_json::to_value(state).unwrap());
        assert_eq!(cleanup["sources"][0]["reason"]["text"], "Native source qualification.");
        assert_eq!(cleanup["entries_retained"], 0);
        assert_eq!(cleanup["entries"], json!([]));
        assert_eq!(cleanup["boundaries"], json!([]));
        assert!(response["operations"].get("cleanup").is_none());
    }
}

#[test]
fn accumulated_parallel_waits_keep_native_totals_without_an_elapsed_share() {
    let mut data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let workload = data.snapshot.workload.as_mut().unwrap();
    workload.queries.truncate(1);
    let query = &mut workload.queries[0];
    query.text = "SELECT id FROM shop.orders".into();
    query.total_time_ms = 1000.0;
    query.executions = 2.0;
    query.waits = vec![culprit_core::WaitStat {
        mechanism: None,
        category: "Lock".into(),
        wait_type: None,
        wait_ms: Some(4000.0),
        tasks: None,
    }];
    let rendered = render_granted_fixture_report(&data).unwrap();
    let category = rendered["categories"].as_array().unwrap().iter().find(|c| c["key"] == "lock").unwrap();
    let query = &category["queries"][0];
    assert_eq!(query["recorded_ms"], 4000.0);
    assert_eq!(query["mean_recorded_ms"], 2000.0);
    assert!(query.get("share_of_query_time").is_none());
    assert!(query.get("share_of_category").is_none(), "independently captured category totals are not a denominator");
}

#[test]
fn file_averages_share_storage_precision_and_leave_untimed_operations_unknown() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let source = &mut report.snapshot.pressure.as_mut().unwrap().files[0];
    source.name = "private-storage-name".into();
    source.reads = 100.0;
    source.read_ms = Some(50.0);
    source.writes = 100.0;
    source.write_ms = Some(0.0);
    let rendered = file(source);
    assert_eq!(rendered["avg_read"], "500 µs");
    assert_eq!(rendered["avg_write"], "0 ms");
    assert_eq!(rendered["file"], "private-storage-name");
    let redacted = &render_redacted_fixture_report(&report).unwrap()["storage"][0];
    assert_eq!(redacted["avg_read"], "500 µs");
    assert_eq!(redacted["avg_write"], "0 ms");
    assert_eq!(redacted["file"], culprit_model::REDACTED_PLACEHOLDER);
    let source = &mut report.snapshot.pressure.as_mut().unwrap().files[0];
    source.read_ms = None;
    source.writes = 0.0;
    let rendered = file(source);
    assert!(rendered["avg_read"].is_null());
    assert!(rendered["avg_write"].is_null());
}

#[test]
fn shared_node_resources_remain_bounded_and_separate_from_database_signals() {
    let mut data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/yugabyte-demo.report.json"
    )))
    .unwrap();
    culprit_core::facts::yugabyte::set_node_resources(
        &mut data.snapshot,
        Some(culprit_yugabyte_portable::reports::NodeResources {
            source: culprit_model::LocalizedText::raw("shared native nodes"),
            observed_from: "2026-10-01T00:00:00Z".into(),
            observed_until: "2026-10-01T00:00:01Z".into(),
            nodes_expected: Some(10_001),
            partial: true,
            notes: vec![culprit_model::LocalizedText::raw("Not database pressure")],
            nodes: (0..10_000)
                .map(|i| culprit_yugabyte_portable::reports::NodeResource {
                    node: format!("{i:032x}"),
                    available: true,
                    cpu_user_fraction: Some(0.99),
                    cpu_system_fraction: Some(0.01),
                    host_memory_total_bytes: None,
                    host_memory_available_bytes: None,
                    host_memory_free_bytes: None,
                    process_memory: None,
                })
                .collect(),
        }),
    )
    .unwrap();
    let resources = culprit_core::facts::yugabyte::node_resources_mut(&mut data.snapshot).unwrap();
    let mut failed = resources.nodes[0].clone();
    failed.node = "ffffffffffffffffffffffffffffffff".into();
    failed.available = false;
    failed.cpu_user_fraction = None;
    failed.cpu_system_fraction = None;
    resources.nodes.push(failed);
    let value = render_granted_fixture_report(&data).unwrap();
    let resources = &value["node_resources"];
    assert_eq!(resources["nodes"].as_array().unwrap().len(), 12);
    assert_eq!(resources["nodes_retained"], 10_001);
    assert_eq!(resources["nodes_available"], 10_000);
    assert_eq!(resources["nodes"][0]["available"], false, "failed nodes must survive the presentation limit");
    assert!(value["operations"].get("node_resources").is_none());
    assert_eq!(resources["nodes"][0]["host_memory_total_bytes"], Value::Null);
    assert!(serde_json::to_vec(resources).unwrap().len() < 6000);
}

#[test]
fn termination_output_bounds_records_and_keeps_native_limits_without_repeating_history() {
    let mut data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/yugabyte-demo.report.json"
    )))
    .unwrap();
    culprit_core::facts::yugabyte::set_termination_history(
        &mut data.snapshot,
        Some(culprit_yugabyte_portable::reports::TerminationHistory {
            source: culprit_model::LocalizedText::raw("native termination buffer"),
            requested_start: "2026-10-01T00:00:00Z".into(),
            requested_end: "2026-10-08T00:00:00Z".into(),
            scope: culprit_model::workload::CounterScope::Node,
            nodes: vec!["sample-node".into()],
            visibility: culprit_model::LocalizedText::raw("native login visibility"),
            partial: true,
            notes: vec![culprit_model::LocalizedText::raw("No failure-rate denominator")],
            events: vec![
                culprit_yugabyte_portable::reports::QueryTermination {
                    query_id: None,
                    node: Some("sample-node".into()),
                    started_at: None,
                    ended_at: "2026-10-02T00:00:00Z".into(),
                    reason: culprit_yugabyte_portable::reports::TerminationReason::Sigkill,
                };
                10_000
            ],
        }),
    )
    .unwrap();
    let history = culprit_core::facts::yugabyte::termination_history_mut(&mut data.snapshot).unwrap();
    let mut older = history.events[0].clone();
    older.reason = culprit_yugabyte_portable::reports::TerminationReason::Sigsegv;
    history.events.push(older);
    let value = render_granted_fixture_report(&data).unwrap();
    let history = &value["terminations"];
    assert_eq!(history["events"].as_array().unwrap().len(), 12);
    assert_eq!(history["records_retained"], 10_001);
    assert_eq!(history["by_reason"]["sigkill"], 10_000);
    assert_eq!(history["by_reason"]["sigsegv"], 1, "older termination categories must survive the event-list limit");
    assert_eq!(history["requested_start"], "2026-10-01T00:00:00Z");
    assert_eq!(history["partial"], true);
    assert!(value["operations"].get("termination_history").is_none());
    assert!(serde_json::to_vec(history).unwrap().len() < 5000);
}

#[test]
fn activity_output_is_bounded_and_does_not_repeat_raw_history_or_invent_durations() {
    let mut data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/yugabyte-demo.report.json"
    )))
    .unwrap();
    culprit_core::facts::yugabyte::set_activity_history(
        &mut data.snapshot,
        Some(culprit_model::waits::ActivityHistory {
            period: culprit_model::waits::ActivityPeriod {
                source: culprit_model::LocalizedText::raw("native test samples"),
                requested_start: "2026-10-01T00:00:00Z".into(),
                requested_end: "2026-10-08T00:00:00Z".into(),
                first_sample: None,
                last_sample: None,
                scope: culprit_model::workload::CounterScope::Node,
                nodes: vec![],
                observations: 20_000.0,
                weighted_observations: 40_000.0,
                partial: false,
                notes: vec![culprit_model::LocalizedText::raw("Task weights are not elapsed time")],
            },
            events: (0..20_000)
                .map(|i| culprit_model::waits::ActivityEvent {
                    node: Some("recorded-node".into()),
                    category: "rpc".into(),
                    component: "YSQL".into(),
                    wait_event: "TableRead".into(),
                    query_id: Some((i + 100).to_string()),
                    observations: 1.0,
                    weighted_observations: 2.0,
                })
                .collect(),
        }),
    )
    .unwrap();
    let result = render_granted_fixture_report(&data).unwrap();
    assert!(result["activity"]["period"]["partial"].as_bool().unwrap());
    let category = &result["activity"]["categories"][0];
    assert_eq!(category["events"].as_array().unwrap().len(), 8);
    assert_eq!(category["queries"].as_array().unwrap().len(), 5);
    assert_eq!(category["weighted_observations"], 20_000.0);
    assert!(category.get("time").is_none());
    assert!(result["operations"].get("activity_history").is_none());
    assert!(serde_json::to_vec(&result).unwrap().len() < 20_000);
}

#[test]
fn waits_consumers_receive_the_measured_value_without_display_rounding() {
    let mut report_data: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    for (value, unit) in [
        (0.004, SignalUnit::Percent),
        (0.000_001, SignalUnit::PerSecond),
        (0.004, SignalUnit::Milliseconds),
        (1e308, SignalUnit::Bytes),
    ] {
        let measured = Signal::new("measured", "Measured signal", value, unit, SignalScope::Sampled);
        report_data.snapshot.pressure.as_mut().unwrap().signals = vec![measured.clone()];
        let sampled = WaitSample {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            taken_at: report_data.snapshot.taken_at.clone(),
            seconds: 30.0,
            method: "Two counter readings".into(),
            total_ms: 0.0,
            categories: vec![],
            signals: vec![measured],
            active_sessions: None,
            notes: vec![],
        };
        let engine = culprit_portable_roster::builtin_roster().require(&sampled.engine).unwrap();
        for response in [
            render_granted_fixture_report(&report_data).unwrap(),
            LiveSample::new(&sampled, engine).unwrap().compact_json(),
        ] {
            assert_eq!(response["signals"][0]["value"].as_f64(), Some(value));
            assert_eq!(response["signals"][0]["unit"], serde_json::to_value(unit).unwrap());
        }
    }
}

#[test]
fn redacted_waits_wire_masks_identities_and_withholds_free_text_while_keeping_measurements() {
    use crate::reports::mssql::{PageWaitExplanation, PageWaitReport};
    use culprit_core::telemetry::*;
    use culprit_model::{
        ActivityKey, Metric, NativeActivityIdentity,
        cleanup_report::{CleanupBoundary, CleanupExplanation, CleanupMechanism, CleanupReference, CleanupReport},
        coverage::{SourceOutcome, SourceState},
        identity::NativeIdentity,
        t,
        wait_resources::{ObservedWaitResource, WaitResourceKind},
    };
    use culprit_mssql_portable::reports::page_waits::PageWaitTaskReference;
    use culprit_mssql_portable::reports::task_space::{
        TaskAllocationActivity, TaskSpaceExplanation, TaskSpaceIdentity, TaskSpaceReport,
    };
    use culprit_postgres_knowledge::retention::CleanupHorizon;
    let mut data = compilation_report_data(2);
    let pool_ev = crate::capture_fixtures::pool_settings::pool_settings_evidence(
        crate::capture_fixtures::pool_settings::PoolSettingsCase::Exact,
    );
    let pool_rows = pool_ev
        .1
        .iter()
        .map(|r| {
            let TelemetryRecord::Setting(row) = r else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    data.set_generic(vec![
        culprit_core::analysis::pool_settings::explain(culprit_core::analysis::pool_settings::PoolSettingsEvidence {
            source: &pool_ev.0,
            observations: &pool_rows,
            read_complete: true,
        })
        .unwrap(),
    ]);
    let idx_ev = crate::capture_fixtures::index_configuration::index_configuration_evidence(
        crate::capture_fixtures::index_configuration::IndexConfigurationCase::Partial,
    );
    let idx_cov = &idx_ev.0.observation.snapshot().unwrap().sources[0];
    let idx_src = culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(&idx_cov.source).unwrap(),
        state: idx_cov.state,
        reason: None,
    };
    let idx_obs = idx_ev
        .1
        .iter()
        .map(|r| {
            let TelemetryRecord::Operational(row) = r else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    let mut idx_report = culprit_core::analysis::index_configuration::explain(
        culprit_core::analysis::table_catalog::MssqlCatalogEvidence {
            description: &idx_ev.0,
            observations: &idx_obs,
            source: &idx_src,
            read_complete: true,
        },
    )
    .unwrap();
    idx_report.source_reason = Some(culprit_model::i18n::ReportText::display_only("CANARY_IDX_SOURCE_REASON"));
    idx_report.entries[0].parent_schema = "canary_idx_schema".into();
    idx_report.entries[0].parent_name = "canary_idx_table".into();
    idx_report.entries[0].index_name = Some("canary_idx_name".into());
    data.put_native_fixture(culprit_core::NativeDetail::IndexConfiguration(vec![idx_report]));

    let key = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "canary-login-gen".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "canary-req-gen".into() }),
        transaction: None,
    };
    data.put_native_fixture(culprit_core::NativeDetail::PageWaits(Box::new(PageWaitReport {
        source_state: Some(SourceState::Partial),
        source_reason: Some(culprit_model::i18n::ReportText::display_only("CANARY_PAGE_SOURCE_REASON")),
        title: culprit_model::message!("view.page_waits.title").into(),
        summary: "Distinct task waits.".into(),
        recorded_incident: None,
        limitations: vec![],
        entries: vec![PageWaitExplanation {
            recorded_request: None,
            observation_key: "canary-page-obs-key".into(),
            request_key: key.clone(),
            task: Some(PageWaitTaskReference { task_address: "deadbeefcafebabe".into(), execution_context_id: 7 }),
            resource: ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new("5:1:4242"),
            },
            title: "Observed task wait".into(),
            blocking: crate::reports::mssql::PageWaitBlockingParticipation::unavailable(),
            explanation: ReportText::display_only("Coordinator context."),
            investigation: ReportText::display_only("Inspect."),
            verify: ReportText::display_only("Compare."),
        }],
    })));
    data.put_native_fixture(culprit_core::NativeDetail::TaskSpace(Box::new(TaskSpaceReport {
        source_state: Some(SourceState::Partial),
        source_reason: Some(culprit_model::i18n::ReportText::display_only("CANARY_TASK_SOURCE_REASON")),
        title: culprit_model::message!("view.task_space.title").into(),
        summary: ReportText::display_only("Native allocation."),
        limitations: vec![],
        entries: vec![TaskSpaceExplanation {
            observation_key: "canary-task-obs-key".into(),
            task: TaskSpaceIdentity {
                session_id: "42".into(),
                request_id: "0".into(),
                execution_context_id: "3".into(),
            },
            activity: TaskAllocationActivity::InternalObjects,
            current_request: None,
            title: ReportText::display_only("Internal-object activity"),
            explanation: ReportText::display_only("No spill."),
            investigation: ReportText::display_only("Inspect."),
            verify: ReportText::display_only("Verify."),
        }],
    })));
    let cleanup_ref = CleanupReference {
        source: "native-retainer-source".into(),
        observation_key: "canary-cleanup-obs-key".into(),
        identity: Some(NativeIdentity::new("canary-cleanup-holder").qualified("gen", "canary-cleanup-gen")),
    };
    data.put_shared_fixture(culprit_core::SharedDetail::Cleanup(Box::new(CleanupReport {
        sources: vec![SourceOutcome {
            source: culprit_model::SourceId::parse("native-retainer-source").unwrap(),
            state: SourceState::Partial,
            reason: Some(culprit_model::LocalizedText::raw("CANARY_CLEANUP_RAW_REASON")),
        }],
        title: culprit_model::message!("view.cleanup.title").into(),
        summary: t!("view.cleanup.summary.entries", n = 1, count = "1"),
        limitations: vec![culprit_model::message!("view.cleanup.limit.ownership").into()],
        boundaries: vec![CleanupBoundary {
            horizon: CleanupHorizon::Data,
            complete: false,
            oldest_observed: vec![cleanup_ref.clone()],
        }],
        entries: vec![CleanupExplanation {
            reference: cleanup_ref,
            mechanisms: vec![CleanupMechanism::ReplicationSlotHorizon],
            title: culprit_model::message!("view.cleanup.retainer.title", name = "canary-cleanup-holder").into(),
            explanation: culprit_model::message!("view.cleanup.retainer.slot").into(),
            metrics: vec![
                Metric::text("Native transaction distance", "9007199254740993").keyed("native-distance:xmin"),
            ],
            investigation: culprit_model::message!("view.cleanup.retainer.investigate").into(),
            verify: culprit_model::message!("view.cleanup.retainer.verify").into(),
        }],
    })));

    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::resolve_report(&data, &roster).unwrap();
    let policy = SqlDisclosure::redacted(admitted.snapshot().engine());
    let response = report_in(&admitted, policy).unwrap();

    // Exact measurements survive redaction.
    let pool = response["sections"][0]["body"]["values"].as_array().unwrap();
    let cell = |key: &str| &pool.iter().find(|value| value["key"] == key).unwrap()["cell"];
    assert_eq!(cell("min_cpu"), &json!({"kind":"number","value":0.0,"unit":"ratio"}));
    assert_ne!(cell("member_database")["value"], "recorded-member");
    assert_eq!(response["cleanup"]["entries"][0]["metrics"][0]["text"], "9007199254740993");
    assert_eq!(response["page_waits"]["entries"][0]["task"]["execution_context_id"], 7);
    assert_eq!(response["query_compilation"]["entries"][0]["metrics"][0]["text"], "9007199254740993");

    // Free-text source reasons are withheld.
    assert!(response["query_compilation"]["source_reason"].is_null());
    assert!(response["page_waits"]["source_reason"].is_null());
    assert!(response["task_space"]["source_reason"].is_null());
    assert!(response["index_configuration"][0]["source_reason"].is_null());

    let encoded = serde_json::to_string(&response).unwrap();
    for canary in [
        "recorded-member",
        "pool-logical-server",
        "canary_idx_schema",
        "canary_idx_table",
        "canary_idx_name",
        "CANARY_IDX_SOURCE_REASON",
        "CANARY_PAGE_SOURCE_REASON",
        "CANARY_TASK_SOURCE_REASON",
        "canary-login-gen",
        "canary-req-gen",
        "canary-page-obs-key",
        "deadbeefcafebabe",
        "5:1:4242",
        "canary-task-obs-key",
        "canary-cleanup-obs-key",
        "canary-cleanup-holder",
        "canary-cleanup-gen",
        "CANARY_CLEANUP_RAW_REASON",
        "native visibility was not qualified",
    ] {
        assert!(!encoded.contains(canary), "redacted waits wire output leaked `{canary}`");
    }
}
