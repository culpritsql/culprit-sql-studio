use culprit_core::telemetry::{publication::project_record, *};
use culprit_evidence::analytical::{catalog::LogicalCatalog, schema};
use culprit_model::Counter;
use culprit_model::plan::digest;
use culprit_model::{
    identity::NativeQueryIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
    resources::ResourceLimitBasis,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
};
use culprit_mssql::{
    catalog::columns::MssqlColumnDefinition, request_work::memory::ExecutionGrantState,
    workload_advice::originals::NativeQueryHint,
};
use culprit_protocol::{ActivityWaitOwner, DeadlockEvent, StatementCounter, StatementCounterSample, TelemetryStream};
use serde_json::{Value, json};

mod investigations;

fn fixture_projection(record: &TelemetryRecord) -> schema::ProjectedRow {
    let (manifest, _) = crate::capture_fixtures::fixture();
    project_record(record, &manifest.source).unwrap()
}

#[test]
fn resource_projection_distinguishes_subject_usage_from_shared_context_without_changing_native_evidence() {
    let (manifest, row) = crate::capture_fixtures::fixture();
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(mut sample)) =
        row.record
    else {
        panic!("resource fixture")
    };
    sample.metrics[0].limit_basis = ResourceLimitBasis::PoolLimit;
    let mut shared = sample.metrics[0].clone();
    shared.scope = culprit_model::MeasurementScope::Server;
    shared.limit_basis = ResourceLimitBasis::InstanceLimit;
    shared.value = Some(80.0);
    sample.metrics.push(shared);
    let record = TelemetryRecord::from(sample);
    let original = serde_json::to_value(&record).unwrap();
    let prepared = project_record(&record, &manifest.source).unwrap();
    let metrics = prepared.get("Metrics").unwrap();
    assert_eq!(metrics[0]["describes_subject"], true);
    assert_eq!(metrics[1]["describes_subject"], false);
    assert_eq!(serde_json::to_value(&record).unwrap(), original);
    assert!(original["data"]["sample"]["metrics"][0].get("describes_subject").is_none());
}

#[test]
fn portable_resource_readback_rejects_missing_or_contradictory_subject_claims() {
    use culprit_core::telemetry::publication::decode_record;
    use culprit_model::{ErrorDetail, error_detail::DeliveryProblem};
    use culprit_protocol::DecodedProjection;

    let (manifest, row) = crate::capture_fixtures::fixture();
    let TelemetryRecord::ResourceSample(ResourceSampleRecord::Portable(mut sample)) = row.record else {
        panic!("portable resource fixture")
    };
    let mut shared = sample.metrics[0].clone();
    shared.scope = culprit_model::MeasurementScope::Server;
    shared.limit_basis = ResourceLimitBasis::InstanceLimit;
    sample.metrics.push(shared);
    let record = TelemetryRecord::from(sample);
    let projection = project_record(&record, &manifest.source).unwrap();
    let values = serde_json::to_value(projection).unwrap();
    assert_eq!(values["NativeSample"], Value::Null);
    let read = |input: &Value| decode_record(&manifest.source, record.stream(), input.as_object().unwrap());
    let DecodedProjection::Record(restored) = read(&values).unwrap() else { panic!() };
    assert_eq!(*restored, record);
    for (index, claim) in [(0, Some(json!(false))), (1, Some(json!(true))), (0, Some(Value::Null)), (1, None)] {
        let mut altered = values.clone();
        let metric = altered["Metrics"][index].as_object_mut().unwrap();
        if let Some(claim) = claim {
            metric.insert("describes_subject".into(), claim);
        } else {
            metric.remove("describes_subject");
        }
        let Err(error) = read(&altered) else { panic!("accepted a false or absent metric subject claim") };
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[test]
fn admission_resource_details_keep_exact_native_counters_and_the_original_receipt_refuses_changed_values() {
    let roster = culprit_portable_roster::builtin_roster();

    use culprit_evidence::delivery::evidence::RowReceipt;

    let (source, records) = crate::capture_fixtures::request_memory::request_memory_evidence_cases()
        .into_iter()
        .find(|(_, records)| {
            records.iter().any(|record| {
                matches!(record,
            TelemetryRecord::Operational(culprit_core::Observation {
                body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::ExecutionGrant(grant),
                )),
                ..
            }) if grant.resource_observation.is_some())
            })
        })
        .expect("shared both-store corpus includes native admission counters");
    let record = records
        .into_iter()
        .find(|record| {
            matches!(record,
        TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::ExecutionGrant(grant),
            )),
            ..
        }) if grant.state == ExecutionGrantState::Waiting)
        })
        .unwrap();
    let (manifest, _) = crate::capture_fixtures::fixture();
    let exported = ExportedRecord::new_in(
        &source,
        &manifest.capture,
        record.clone(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let receipt = RowReceipt::from_export(&exported, 1).unwrap();
    let mut batch = manifest.batches[0].clone();
    batch.batch_id = exported.batch_id.clone();
    batch.stream = TelemetryStream::OperationalSamples;
    batch.rows = vec![receipt.clone()];
    assert!(batch.validate_row(&source, &manifest.capture, 1, &exported).is_ok());

    let prepared = project_record(&record, &source).unwrap();
    let projected = wire(schema::facts::operational(&[]).unwrap(), &prepared);
    let details: Value = serde_json::from_str(projected["Details"].as_str().unwrap()).unwrap();
    assert_eq!(
        details["resource_observation"],
        json!({
            "available_kibibytes":"-64", "granted_kibibytes":"9007199254740993", "grantee_count":"0", "waiter_count":null,
        })
    );
    let mut changed = record;
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::ExecutionGrant(grant),
            )),
        ..
    }) = &mut changed
    else {
        panic!()
    };
    grant.resource_observation.as_mut().unwrap().available_kibibytes = Some("0".into());
    assert!(changed.is_valid());
    let changed =
        ExportedRecord::new_in(&source, &manifest.capture, changed, roster.require(&source.target.engine()).unwrap())
            .unwrap();
    assert_ne!(RowReceipt::from_export(&changed, 1).unwrap().payload_digest, receipt.payload_digest);
    assert!(batch.validate_row(&source, &manifest.capture, 1, &changed).is_err());
}
#[test]
fn diagnostic_details_reference_private_scopes_while_native_recovery_evidence_stays_exact() {
    let mut seen = Vec::new();
    for (source, records) in crate::capture_fixtures::diagnostics::diagnostic_evidence_cases() {
        let record = &records[0];
        let original = serde_json::to_value(record).unwrap();
        let original_bytes = serde_json::to_vec(record).unwrap();
        let prepared = project_record(record, &source).unwrap();
        let scope: DiagnosticScope =
            serde_json::from_value(original["data"]["body"]["data"]["episode"]["scope"].clone()).unwrap();
        let mut reference = json!({"key": scope.binding_key().unwrap()});
        if scope.only_writer {
            // Two incidents of one scope can differ in it, so each row has its own.
            reference["seen"] = json!({"only_writer": true});
            seen.push(source.target.clone());
        }
        assert_eq!(serde_json::to_vec(record).unwrap(), original_bytes);
        let projected = wire(schema::facts::operational(&[]).unwrap(), &prepared);
        let details: Value = serde_json::from_str(projected["Details"].as_str().unwrap()).unwrap();
        let mut expected = original["data"]["body"]["data"].clone();
        assert_eq!(expected["episode"]["scope"]["target"], serde_json::to_value(&source.target).unwrap());
        expected["episode"]["scope"] = reference;
        assert_diagnostic_projection(&prepared, record, &expected);
        let details = with_every_row(details);
        assert_eq!(
            details, expected,
            "warehouse Details have the reference to the private scope and what one poll found out"
        );
        let encoded = serde_json::to_string(&prepared).unwrap();
        assert!(!encoded.contains("private-diagnostic"));
        assert!(!encoded.contains("/private/diagnostics"));
    }
    assert_eq!(seen.len(), 1, "one of the incidents was opened by a poll of the only writer");
}

fn assert_diagnostic_projection(prepared: &schema::ProjectedRow, record: &TelemetryRecord, expected_details: &Value) {
    let TelemetryRecord::Operational(culprit_core::Observation {
        source,
        key,
        scope,
        identity,
        window,
        coverage,
        body,
    }) = record
    else {
        panic!("diagnostic observation")
    };
    let envelope = if identity.is_none() && window.is_none() && coverage.is_none() {
        Value::Null
    } else {
        json!({"identity":identity, "window":window, "coverage":coverage})
    };
    assert_eq!(prepared.get("NativeSource").unwrap(), &json!(source));
    assert_eq!(prepared.get("FactKey").unwrap(), &json!(key));
    assert_eq!(prepared.get("MeasurementScope").unwrap(), &json!(scope));
    assert_eq!(prepared.get("FactKind").unwrap(), &json!(body)["kind"]);
    assert_eq!(prepared.get("ObservationEnvelope").unwrap(), &envelope);
    assert_eq!(&with_every_row(prepared.get("Details").unwrap().clone()), expected_details);
}

/// The archive names each row of the evidence once, among the inputs. Here every place that refers to one has it again.
fn with_every_row(mut details: Value) -> Value {
    fn put_back(value: &mut Value, rows: &[Value]) {
        match value {
            Value::Object(fields) => match fields.get("$input") {
                Some(at) => *value = rows[usize::try_from(at.as_u64().unwrap()).unwrap()].clone(),
                None => fields.values_mut().for_each(|field| put_back(field, rows)),
            },
            Value::Array(items) => items.iter_mut().for_each(|item| put_back(item, rows)),
            _ => {}
        }
    }
    let inputs = details["inputs"].take();
    let rows: Vec<_> = inputs["rows"]
        .as_array()
        .unwrap()
        .iter()
        .cloned()
        .map(|mut row| {
            let fields = row.as_object_mut().unwrap();
            let batch = usize::try_from(fields.remove("batch").unwrap().as_u64().unwrap()).unwrap();
            fields.extend(inputs["batches"][batch].as_object().unwrap().clone());
            row
        })
        .collect();
    put_back(&mut details, &rows);
    details["inputs"] = rows.into();
    details
}

fn wire(schema: schema::LogicalSchema, input: &schema::ProjectedRow) -> Value {
    let values = schema.project(input).unwrap();
    serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap()
}
#[test]
fn every_analytical_stream_has_one_complete_bounded_schema_and_checkpoints_stay_recovery_only() {
    let catalog = LogicalCatalog::new().unwrap();
    assert_eq!(
        catalog.schemas().count(),
        TelemetryStream::ALL.into_iter().filter(|stream| stream.delivery_required()).count()
    );
    let mut tables = std::collections::BTreeSet::new();
    for stream in TelemetryStream::ALL {
        match stream {
            TelemetryStream::DiagnosticCheckpoints => {
                assert!(catalog.get(stream).is_err())
            }
            _ => {
                let schema = catalog.get(stream).unwrap();
                assert!(tables.insert(schema.table()));
                assert!(schema.columns().len() <= 128);
                assert!(schema.columns().iter().all(|column| !column.name.starts_with("Has")));
            }
        }
    }
}
#[test]
fn native_activity_keeps_owner_generations_separate_counters_and_bounded_utf8_sql_references() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut activity = crate::capture_fixtures::activity::activity_observation(DefinitionPayload::sql_with_grammar(
        &format!(
            "{} WHERE token='private-activity-value';",
            crate::capture_fixtures::compilation_definitions::short_unicode_select()
        ),
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
    ));
    activity
        .wait
        .as_mut()
        .unwrap()
        .owners
        .push(ActivityWaitOwner::Session { id: "63".into(), generation: Some("observed-owner-generation".into()) });
    assert!(activity.is_valid());
    let original = serde_json::to_vec(&activity).unwrap();
    let projected = fixture_projection(&TelemetryRecord::from(activity.clone()));
    let payload = &projected.get("DefinitionPayloads").unwrap()[0];
    assert_eq!(payload["pointer"], "/record/data/statement");
    assert_eq!(payload["preview_truncated"], true);
    assert!(payload["preview"].as_str().unwrap().len() <= 1024);
    let statement = &projected.get("ActivityFacts").unwrap()["statement"];
    assert_eq!(statement, payload);
    assert!(statement.get("text").is_none());
    assert_eq!(serde_json::to_vec(&activity).unwrap(), original);
    let projected = wire(schema::activity::observations(&[]).unwrap(), &projected);
    assert_eq!(projected["ElapsedMs"], "9007199254740993");
    assert_eq!(projected["SessionCpuMs"], "11");
    assert_eq!(projected["RequestCpuMs"], "0");
    assert!(projected["RequestWrites"].is_null());
    assert_eq!(
        serde_json::from_str::<Value>(projected["WaitOwners"].as_str().unwrap()).unwrap()[0]["generation"],
        Value::Null
    );
    assert_eq!(projected["ClientApplication"], "collector-name");
    let owners: Value = serde_json::from_str(projected["WaitOwners"].as_str().unwrap()).unwrap();
    assert_eq!(owners[1]["generation"], "observed-owner-generation");
    assert!(!serde_json::to_string(&projected).unwrap().contains("private-activity-value"));
}

#[test]
fn a_client_column_of_the_archive_holds_no_password_from_an_old_record() {
    let (_, records) = crate::capture_fixtures::activity::activity_evidence_cases().remove(0);
    let TelemetryRecord::Activity(mut activity) = records[0].clone() else { panic!() };
    activity.client = Some(culprit_model::plan::ActivityClient {
        application: serde_json::from_value("App=orders;Pwd=pa55".into()).unwrap(),
        user: Some("reader".into()),
        host: None,
    });
    let projected = fixture_projection(&TelemetryRecord::Activity(activity));
    let columns = wire(schema::activity::observations(&[]).unwrap(), &projected);
    assert_eq!(columns["ClientApplication"], "App=orders;Pwd=…");
    assert_eq!(columns["ClientUser"], "reader");
    assert!(columns["ClientHost"].is_null());
}

#[test]
fn activity_facts_keep_unknowns_and_native_statement_identity_without_copying_full_sql_into_projection() {
    let (source, records) = crate::capture_fixtures::activity::activity_evidence_cases().remove(0);
    let TelemetryRecord::Activity(native) = &records[0] else { panic!() };
    let prepared = project_record(&records[0], &source).unwrap();
    let projection = wire(schema::activity::observations(&[]).unwrap(), &prepared);
    let facts: Value = serde_json::from_str(projection["ActivityFacts"].as_str().unwrap()).unwrap();
    let token: Value = serde_json::from_str(projection["StatementIdentity"].as_str().unwrap()).unwrap();
    assert_eq!(token, serde_json::to_value(native.statement_identity.as_ref().unwrap()).unwrap());
    assert_eq!(facts["statement_identity"], token);
    assert!(facts["open_transactions"].is_null());
    assert_eq!(facts["session_counters"]["logical_reads"], "18446744073709551615");
    assert_eq!(facts["client"]["user"], "");
    assert!(facts["client"]["host"].is_null());
    assert!(facts["statement"].get("text").is_none());
    assert_eq!(facts["statement"]["pointer"], "/record/data/statement");
    assert!(!serde_json::to_string(&projection).unwrap().contains("private-activity-canary"));
    assert!(source.observation.activity().unwrap().is_valid());
}

#[test]
fn activity_lock_wait_verdict_projects_unknown_and_native_negative_separately() {
    let mut activity = crate::capture_fixtures::activity::activity_observation(DefinitionPayload::Unavailable {
        reason: PayloadUnavailable::NotCollected,
    });
    for verdict in [None, Some(false), Some(true)] {
        activity.waiting_on_lock = verdict;
        let projected = fixture_projection(&TelemetryRecord::from(activity.clone()));
        let projection = wire(schema::activity::observations(&[]).unwrap(), &projected);
        let expected = serde_json::to_value(verdict).unwrap();
        assert_eq!(projection["WaitingOnLock"], expected);
        let facts: Value = serde_json::from_str(projection["ActivityFacts"].as_str().unwrap()).unwrap();
        assert_eq!(facts["waiting_on_lock"], expected);
    }
}

#[test]
fn catalog_expressions_and_tuning_bodies_are_references_with_their_native_metadata_intact() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let column =
        serde_json::from_str::<MssqlColumnDefinition>(include_str!("../../../../fixtures/telemetry-column.json"))
            .unwrap();
    let fact = ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlColumn(Box::new(column)),
    ));
    let row = ObjectDefinitionRecord::new("columns".into(), fact).unwrap();
    let projected = wire(
        schema::facts::objects(&[]).unwrap(),
        &fixture_projection(&TelemetryRecord::ObjectDefinition(row.clone())),
    );
    assert_eq!(projected["DefinitionVersion"], row.version.as_str());
    let details: Value = serde_json::from_str(projected["Details"].as_str().unwrap()).unwrap();
    assert_eq!(details["default"]["payload"]["reason"], "oversized");
    assert_eq!(details["max_length"], 80);
    // A long hint body made of individually admissible names, so its retained payload still exceeds the preview.
    let columns = format!("{}, ", "x".repeat(98)).repeat(1_999);
    let hint_sql = format!("SELECT {columns}{}", "y".repeat(93));
    assert_eq!(hint_sql.len(), 200_000);
    let hint = NativeQueryHint {
        hint_id: "1".into(),
        query_id: "7".into(),
        scope: culprit_mssql_portable::reports::tuning::QueryStoreScope::Local,
        hint: DefinitionPayload::sql_with_grammar(
            &hint_sql,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
        ),
        failures: Counter::new(9_007_199_254_740_993),
        last_failure_reason: None,
        native_source: None,
        native_source_name: None,
        reset: culprit_model::ResetMarker::Unknown,
    };
    let row = TelemetryRecord::Tuning(OwnStateObservation {
        source: "query-hints".into(),
        fact: culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::MssqlTuningQueryHint(
            Box::new(hint),
        )),
    });
    assert!(row.is_valid());
    let projected = wire(schema::facts::tuning(&[]).unwrap(), &fixture_projection(&row));
    assert_eq!(projected["DetailState"], "inline");
    let details: Value = serde_json::from_str(projected["Details"].as_str().unwrap()).unwrap();
    assert_eq!(details["failures"], "9007199254740993");
    assert_eq!(details["hint"]["bytes"], 200_000);
    assert!(details["hint"]["text"].is_null());
}
#[test]
fn large_deadlock_graphs_keep_signal_fields_and_explicit_full_evidence_references() {
    let mut row = DeadlockEvent {
        position: digest(b"event"),
        file_id: digest(b"file"),
        file_offset: "18446744073709551615".into(),
        graph_ordinal: 2,
        at: "2026-11-11T06:00:00Z".into(),
        pattern: culprit_model::deadlock::DeadlockPattern::Cycle,
        processes: vec![culprit_model::deadlock::DeadlockProcess {
            id: "p1".into(),
            victim: true,
            statement: Some("x".repeat(200_000)),
            ..Default::default()
        }],
        resources: vec![],
    };
    let projected =
        wire(schema::facts::deadlocks(&[]).unwrap(), &fixture_projection(&TelemetryRecord::Deadlock(row.clone())));
    assert_eq!(projected["DetailState"], "inline");
    let details: Value = serde_json::from_str(projected["Details"].as_str().unwrap()).unwrap();
    assert_eq!(details["processes"][0]["statement"]["bytes"], 200_000);
    row.resources = vec![
        culprit_model::deadlock::DeadlockResource {
            id: "r1".into(),
            kind: "keylock".into(),
            object: Some("x".repeat(2048)),
            ..Default::default()
        };
        256
    ];
    assert!(row.is_valid());
    let projected = wire(schema::facts::deadlocks(&[]).unwrap(), &fixture_projection(&TelemetryRecord::Deadlock(row)));
    assert_eq!(projected["DetailState"], "recovery-object");
    assert!(projected["Details"].is_null());
    assert_eq!(projected["ProcessCount"], 1);
    assert_eq!(projected["ResourceCount"], 256);
    assert_eq!(projected["VictimCount"], 1);
    assert_eq!(projected["FileOffset"], "18446744073709551615");
}

#[test]
fn cumulative_query_facts_keep_exact_totals_units_and_resets_in_the_analytical_contract() {
    let sample = StatementCounterSample {
        member: None,
        scope: culprit_model::MeasurementScope::Database,
        distributions: vec![],
        identity: NativeQueryIdentity {
            query_id: "fingerprint".into(),
            qualifiers: [("userid".into(), "17".into())].into(),
        },
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T06:00:00Z").unwrap(),
        reset: culprit_model::ResetMarker::Unknown,
        totals: vec![
            StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(9_007_199_254_740_993),
            },
            StatementCounter {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(1.25),
            },
            StatementCounter {
                key: RuntimeMetricKey::LogicalReads,
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 16384 },
                total: MeasurementValue::count(7),
            },
        ],
    };
    let project = |sample: StatementCounterSample| {
        let record = TelemetryRecord::Operational(culprit_core::Observation::sample(
            culprit_mysql_knowledge::digest_history::MYSQL_DIGEST_SOURCE,
            sample.key().unwrap(),
            culprit_core::ObservationBody::StatementCounters(Box::new(sample)),
        ));
        assert!(record.is_valid());
        fixture_projection(&record)
    };
    let schema = schema::facts::operational(&[]).unwrap();
    let prepared = project(sample.clone());
    let projected = wire(schema::facts::operational(&[]).unwrap(), &prepared);
    let details: Value = serde_json::from_str(projected["Details"].as_str().unwrap()).unwrap();
    assert_eq!(projected["FactKind"], "statement-counters");
    assert_eq!(serde_json::from_value::<StatementCounterSample>(details).unwrap(), sample);
    let before = schema.project(&prepared).unwrap();
    let mut changed_unit = sample.clone();
    changed_unit.totals[2].unit = RuntimeMetricUnit::Pages { bytes_per_page: 8192 };
    let changed = project(changed_unit);
    assert_eq!(changed.get("Details").unwrap()["totals"][2]["unit"]["bytes_per_page"], 8192);
    assert_ne!(schema.project(&changed).unwrap(), before, "readback must prove native units as well as totals");
    let mut changed_reset = sample;
    changed_reset.reset = culprit_model::ResetMarker::Generation("new-epoch".into());
    let changed = project(changed_reset);
    assert_eq!(changed.get("Details").unwrap()["reset"], json!({"kind":"generation","value":"new-epoch"}));
    assert_ne!(schema.project(&changed).unwrap(), before, "reset evidence is part of the exact publication proof");
}
