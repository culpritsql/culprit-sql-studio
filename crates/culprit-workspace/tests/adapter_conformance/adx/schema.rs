use culprit_core::telemetry::{TelemetryRecord, publication::project_record};
use culprit_evidence::analytical::schema::ProjectedRow;
use culprit_model::{
    identity::NativeIdentity,
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit,
        StatementReferences,
    },
};
use culprit_protocol::query_definitions::{PlanDefinition, QueryDefinition};
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use culprit_store_adx::projection::{self, ScalarType};
use culprit_store_adx::schema::*;
use serde_json::{Value, json};

#[test]
fn one_schema_drives_column_types_mapping_and_exact_value_verification() {
    let schema = Schema::new(
        "FixtureV1",
        [
            Field::required("Count", ScalarType::ExactCounter),
            Field::optional("Label", ScalarType::String),
            Field::required("Facts", ScalarType::JsonContainer),
        ],
    )
    .unwrap();
    let input = ProjectedRow::from_cells([
        ("Count", json!("9007199254740993")),
        ("Label", Value::Null),
        ("Facts", json!({"a": 2.0})),
    ])
    .unwrap();
    let values = schema.project(&input).unwrap();
    assert_eq!(values, vec![json!("9007199254740993"), json!(false), json!(""), json!({"a":2.0})]);
    let expected = projection::digest(&values).unwrap();
    let returned = vec![json!("9007199254740993.0"), json!(false), json!(""), json!("{\"a\":2}")];
    assert_eq!(schema.returned_digest(&returned).unwrap(), expected);
    let mut changed = returned.clone();
    changed[0] = json!("9007199254740992");
    assert_ne!(schema.returned_digest(&changed).unwrap(), expected);
    changed = returned.clone();
    changed[1] = json!(true);
    assert_ne!(schema.returned_digest(&changed).unwrap(), expected);
    assert!(schema.create_table().contains("Count:decimal, HasLabel:bool, Label:string, Facts:string"));
    assert!(schema.verification_projection().contains("Count=tostring(Count)"));
    assert!(schema.verification_projection().contains("Facts=tostring(Facts)"));
    assert!(schema.create_mapping().unwrap().contains("$.HasLabel"));
    let wire = schema.encode(&values).unwrap();
    assert_eq!(wire.last(), Some(&b'\n'));
    assert_eq!(serde_json::from_slice::<Value>(&wire).unwrap()["Count"], "9007199254740993");
}
#[test]
fn schema_changes_cannot_reuse_projection_indexes_and_invalid_column_sets_are_refused() {
    let first = Schema::new("FixtureV1", [Field::required("Value", ScalarType::Long)]).unwrap();
    let second = Schema::new("FixtureV1", [Field::required("Value", ScalarType::ExactCounter)]).unwrap();
    assert_ne!(first.digest(), second.digest());
    assert!(Schema::new("unsafe; command", [Field::required("Value", ScalarType::Long)]).is_err());
    assert!(
        Schema::new(
            "FixtureV1",
            [Field::optional("Value", ScalarType::String), Field::required("HasValue", ScalarType::Bool)]
        )
        .is_err()
    );
    assert!(first.project(&ProjectedRow::default()).is_err());
    assert!(first.returned_digest(&[]).is_err());
}

#[test]
fn a_missing_nullable_producer_cannot_be_read_as_an_absent_or_empty_string() {
    use culprit_model::{error::ErrorDetail, error_detail::DeliveryProblem};
    let label_schema =
        |field| Schema::new("LabelFixture", [Field::required("RowId", ScalarType::Long), field]).unwrap();
    let optional = label_schema(Field::optional("Label", ScalarType::String));
    let required = label_schema(Field::required("Label", ScalarType::String));
    assert_ne!(optional.digest(), required.digest());
    let missing = ProjectedRow::from_cells([("RowId", json!(1))]).unwrap();
    assert_eq!(optional.project(&missing).unwrap_err().detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    let unknown = ProjectedRow::from_cells([("RowId", json!(1)), ("Label", Value::Null)]).unwrap();
    let empty = ProjectedRow::from_cells([("RowId", json!(1)), ("Label", json!(""))]).unwrap();
    assert_eq!(optional.project(&unknown).unwrap(), [json!(1), json!(false), json!("")]);
    assert_eq!(optional.project(&empty).unwrap(), [json!(1), json!(true), json!("")]);
    assert!(required.project(&unknown).is_err());
}

#[test]
fn structured_json_is_stored_as_text_without_promoting_native_strings_or_losing_counter_digits() {
    let schema = Schema::new(
        "FixtureV1",
        [Field::required("Facts", ScalarType::JsonContainer), Field::optional("Missing", ScalarType::JsonContainer)],
    )
    .unwrap();
    let facts = json!({"at":"2020-01-01T06:00:00Z","id":"ABCDEF01-2345-6789-ABCD-EF0123456789","count":"18446744073709551615","values":["21",null,2.0]});
    let input = ProjectedRow::from_cells([("Facts", facts.clone()), ("Missing", Value::Null)]).unwrap();
    let expected = schema.project(&input).unwrap();
    let wire: Value = serde_json::from_slice(&schema.encode(&expected).unwrap()).unwrap();
    assert_eq!(wire["Facts"].as_str().unwrap(), serde_json::to_string(&facts).unwrap());
    assert!(wire["Missing"].is_null());
    let returned = vec![wire["Facts"].clone(), json!("")];
    assert_eq!(schema.returned_digest(&returned).unwrap(), projection::digest(&expected).unwrap());
    let mut changed = facts.clone();
    changed["at"] = json!("2020-01-01T06:00:00.0000000Z");
    assert_ne!(
        schema.returned_digest(&[json!(changed.to_string()), json!("")]).unwrap(),
        projection::digest(&expected).unwrap(),
        "ingestion must not silently rewrite a nested native string"
    );
    assert!(schema.create_table().contains("Facts:string"));
}

#[test]
fn runtime_projection_covers_the_native_contract_and_preserves_counts_units_and_nulls() {
    use culprit_core::telemetry::RuntimeMeasurement;
    use culprit_model::runtime_measurement::NativeMeasurementKey;
    let native = RuntimeMeasurement {
        key: NativeMeasurementKey {
            cohort: None,
            native: NativeIdentity::new("1")
                .qualified("plan_id", "2")
                .qualified("replica_group_id", "3")
                .qualified("execution_type", "4".to_string()),
            references: StatementReferences {
                query: Some(NativeDefinitionReference {
                    native: NativeIdentity::new("q"),
                    definition_id: Some("b".repeat(64)),
                }),
                plan: Some(NativeDefinitionReference {
                    native: NativeIdentity::new("2"),
                    definition_id: Some("a".repeat(64)),
                }),
            },
        },
        executions: culprit_model::Counter::new(9_007_199_254_740_993),
        metrics: vec![
            RuntimeMetric {
                minimum: Some(MeasurementValue::Real(2.5)),
                maximum: Some(MeasurementValue::Real(24.5)),
                standard_deviation: Some(3.5),
                ..RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Microseconds, 13.5)
            },
            RuntimeMetric::average(RuntimeMetricKey::CpuTime, RuntimeMetricUnit::Microseconds, 7.5),
            RuntimeMetric::average(
                RuntimeMetricKey::LogicalReads,
                RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                11.5,
            ),
            RuntimeMetric::average(
                RuntimeMetricKey::PhysicalReads,
                RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                1.5,
            ),
            RuntimeMetric::average(RuntimeMetricKey::Rows, RuntimeMetricUnit::Count, 17.5),
            RuntimeMetric::average(RuntimeMetricKey::Parallelism, RuntimeMetricUnit::Ratio, 4.5),
            RuntimeMetric::average(
                RuntimeMetricKey::PeakMemory,
                RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                19.5,
            ),
            RuntimeMetric::average(
                RuntimeMetricKey::Native("mssql.clr-time".into()),
                RuntimeMetricUnit::Microseconds,
                5.5,
            ),
            RuntimeMetric::average(RuntimeMetricKey::LogBytes, RuntimeMetricUnit::Bytes, 23.5),
            RuntimeMetric::average(
                RuntimeMetricKey::TemporaryStorage,
                RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                29.5,
            ),
        ],
        page_server_reads: None,
        is_forced: Some(false),
        first_execution_at: Some("2026-11-11T06:00:00Z".into()),
        last_execution_at: Some("2026-11-11T06:01:00Z".into()),
    };
    let logical = culprit_evidence::analytical::schema::queries::runtime(&[]).unwrap();
    let schema = Schema::from_logical(logical).unwrap();
    let wire = wire(&schema, &TelemetryRecord::QueryRuntime(native.clone()));
    let RuntimeMeasurement {
        key: NativeMeasurementKey { native: NativeIdentity { id, qualifiers, original }, cohort, references },
        executions,
        metrics: native_metrics,
        page_server_reads,
        is_forced,
        first_execution_at,
        last_execution_at,
    } = native;
    assert!(original.is_none(), "a name that nobody withheld has no original beside it");
    assert_eq!(wire["NativeRowId"], id);
    assert_eq!(json_cell(&wire, "NativeDimensions"), json!(qualifiers));
    assert_eq!(json_cell(&wire, "NativeReferences"), json!(references));
    assert_eq!(wire["QueryDefinitionId"], references.query.unwrap().definition_id.unwrap());
    assert_eq!(wire["PlanDefinitionId"], references.plan.unwrap().definition_id.unwrap());
    assert_eq!(wire.get("NativeCohort"), Some(&json!(cohort)));
    assert_eq!(wire["Executions"], json!(executions));
    assert_eq!(wire.get("PageServerReads"), Some(&json!(page_server_reads)));
    assert_eq!(wire["IsForced"], json!(is_forced));
    for (column, instant) in [("FirstExecutionAt", first_execution_at), ("LastExecutionAt", last_execution_at)] {
        let expected = chrono::DateTime::parse_from_rfc3339(&instant.unwrap()).unwrap();
        assert_eq!(wire[column], expected.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true));
    }
    let metrics = json_cell(&wire, "Metrics");
    assert_eq!(metrics, json!(native_metrics));
    let metric = |kind: &str| metrics.as_array().unwrap().iter().find(|metric| metric["key"]["kind"] == kind);
    assert_eq!(metric("duration").unwrap()["average"], 13.5);
    assert_eq!(metric("cpu-time").unwrap()["unit"]["kind"], "microseconds");
    assert_eq!(metric("logical-reads").unwrap()["unit"]["bytes_per_page"], 8192);
    assert_eq!(metric("log-bytes").unwrap()["average"], 23.5);
    assert!(metric("logical-writes").is_none());
}

fn json_cell(wire: &Value, column: &str) -> Value {
    serde_json::from_str(wire[column].as_str().unwrap()).unwrap()
}

#[test]
fn wait_totals_keep_exact_milliseconds_and_are_not_confused_with_average_waits() {
    use culprit_model::runtime_measurement::{NativeMeasurementKey, WaitMeasurement};
    let native = WaitMeasurement {
        key: NativeMeasurementKey {
            cohort: None,
            native: NativeIdentity::new("1")
                .qualified("plan_id", "2")
                .qualified("replica_group_id", "3")
                .qualified("execution_type", "0".to_string()),
            references: StatementReferences {
                query: Some(NativeDefinitionReference {
                    native: NativeIdentity::new("q"),
                    definition_id: Some("b".repeat(64)),
                }),
                plan: Some(NativeDefinitionReference {
                    native: NativeIdentity::new("2"),
                    definition_id: Some("a".repeat(64)),
                }),
            },
        },
        category: "7".to_string(),
        unit: RuntimeMetricUnit::Milliseconds,
        total: Some(MeasurementValue::count(9_007_199_254_740_993)),
        average: Some(13.5),
        minimum: Some(MeasurementValue::count(2)),
        maximum: Some(MeasurementValue::count(23)),
        last: None,
        standard_deviation: None,
        category_description: None,
        outcome_description: None,
    };
    let schema = Schema::from_logical(culprit_evidence::analytical::schema::queries::waits(&[]).unwrap()).unwrap();
    let wire = wire(&schema, &TelemetryRecord::QueryWaits(native));
    assert_eq!(wire["WaitCategory"], "7");
    assert_eq!(
        serde_json::from_str::<Value>(wire["TotalWait"].as_str().unwrap()).unwrap()["value"],
        "9007199254740993"
    );
    assert_eq!(wire["TimeUnit"], "milliseconds");
    assert_eq!(wire["AverageWait"], 13.5);
    assert_eq!(serde_json::from_str::<Value>(wire["MinimumWait"].as_str().unwrap()).unwrap()["value"], "2");
    assert_eq!(serde_json::from_str::<Value>(wire["MaximumWait"].as_str().unwrap()).unwrap()["value"], "23");
}

fn wire(schema: &Schema, record: &TelemetryRecord) -> Value {
    let (manifest, _) = crate::capture_fixtures::fixture();
    let input = project_record(record, &manifest.source).unwrap();
    let values = schema.project(&input).unwrap();
    serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap()
}

#[test]
fn definitions_keep_native_provenance_and_payload_references_without_copying_large_sql_into_adx() {
    use culprit_core::telemetry::*;
    use culprit_model::{
        identity::{NativePlanIdentity, NativeQueryIdentity},
        plan::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION, digest},
        workload::StatementOrigin,
    };
    let text = "SELECT variable_name; ".repeat(20_000);
    let sql_sha = digest(text.as_bytes());
    let identity = NativeQueryIdentity {
        query_id: "7".into(),
        qualifiers: [
            ("context_settings_id".into(), "3".into()),
            ("object_id".into(), "0".into()),
            ("query_hash".into(), "0123456789ABCDEF".into()),
            ("initial_compile_at".into(), "2026-11-11T06:00:00Z".into()),
        ]
        .into(),
    };
    let query = QueryDefinition {
        variant_family: None,
        id: digest(b"definition"),
        origin: StatementOrigin::CulpritMonitoring,
        monitoring_template_id: Some(digest(b"monitoring-template")),
        identity: identity.clone(),
        context: Default::default(),
        context_available: false,
        source_text_bytes: Some("840000".into()),
        sql: DefinitionPayload::Available {
            text,
            sha256: culprit_model::Digest::parse(&sql_sha).unwrap(),
            redaction_version: REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        },
    };
    assert!(query.is_valid());
    let query_id = query.id.clone();
    let projected = wire(
        &Schema::from_logical(culprit_evidence::analytical::schema::definitions::queries(&[]).unwrap()).unwrap(),
        &TelemetryRecord::QueryDefinition(query),
    );
    assert_eq!(projected["StatementOrigin"], "culprit-monitoring");
    assert_eq!(projected["SqlPayloadSha256"], sql_sha);
    assert_eq!(projected["NativeSourceTextBytes"], "840000");
    assert_eq!(projected["CompilationContextAvailable"], false);
    assert!(serde_json::to_vec(&projected).unwrap().len() < 4_000);
    let plan = PlanDefinition {
        id: digest(b"plan"),
        identity: NativePlanIdentity {
            plan_id: "9".into(),
            query: identity,
            qualifiers: [
                ("plan_hash".into(), "FEDCBA9876543210".into()),
                ("initial_compile_at".into(), "2026-11-11T06:00:01Z".into()),
            ]
            .into(),
        },
        query_definition_id: Some(query_id),
        source_text_bytes: None,
        plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
        engine_version: Some("native-version".into()),
        native_properties: [("compatibility_level".into(), "170".to_string())].into(),
    };
    let projected = wire(
        &Schema::from_logical(culprit_evidence::analytical::schema::definitions::plans(&[]).unwrap()).unwrap(),
        &TelemetryRecord::PlanDefinition(plan),
    );
    assert_eq!(projected["PlanPayloadState"], "unavailable");
    assert_eq!(projected["PlanPayloadUnavailableReason"], "restricted");
    assert_eq!(projected["HasPlanPayloadSha256"], false);
    assert!(projected["NativeSourceTextBytes"].is_null());
}

#[test]
fn resource_metrics_preserve_scope_units_aggregation_and_unknown_values() {
    use culprit_core::telemetry::*;
    use culprit_model::resources::{ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit};
    let metric = ResourceMetricSample {
        key: "cpu".into(),
        unit: ResourceUnit::Percent,
        scope: culprit_model::MeasurementScope::Database,
        statistic: ResourceStatistic::Maximum,
        period_ms: Some(15000),
        limit_basis: ResourceLimitBasis::DatabaseLimit,
        value: None,
    };
    let native = ResourceMeasurement {
        replica_role: None,
        data_io_accounting: culprit_model::resources::DataIoAccounting::Unknown,
        at: "2026-11-11T06:00:00Z".into(),
        replica_id: Some("primary".into()),
        metrics: vec![metric],
    };
    let schema = Schema::from_logical(culprit_evidence::analytical::schema::samples::resources(&[]).unwrap()).unwrap();
    let projected = wire(&schema, &TelemetryRecord::from(native));
    let metrics: Value = serde_json::from_str(projected["Metrics"].as_str().unwrap()).unwrap();
    assert_eq!(metrics[0]["scope"], "database");
    assert_eq!(metrics[0]["unit"], "percent");
    assert_eq!(metrics[0]["statistic"], "maximum");
    assert_eq!(metrics[0]["period_ms"], 15000);
    assert_eq!(metrics[0]["describes_subject"], true);
    assert!(metrics[0]["value"].is_null());
}

#[test]
fn pool_history_keeps_absent_replica_storage_units_and_broader_host_context_in_exact_readback() {
    let (source, record) = crate::common::collector::pool_history();
    let input = project_record(&record, &source).unwrap();
    let schema = Schema::from_logical(culprit_evidence::analytical::schema::samples::resources(&[]).unwrap()).unwrap();
    let values = schema.project(&input).unwrap();
    let encoded: Value = serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap();
    assert_eq!(encoded["HasReplicaId"], false);
    assert_eq!(encoded["ReplicaId"], "");
    let metrics: Value = serde_json::from_str(encoded["Metrics"].as_str().unwrap()).unwrap();
    assert_eq!(metrics[0]["value"], 0.0);
    assert!(metrics[1]["value"].is_null());
    assert_eq!(metrics[2]["unit"], "bytes");
    assert_eq!(metrics[2]["value"], 536870912.0);
    assert_eq!(metrics[3]["describes_subject"], false);
    assert!(metrics.as_array().unwrap().iter().all(|metric| metric["period_ms"].is_null()));
    let returned = schema.columns().iter().map(|column| encoded[&column.name].clone()).collect::<Vec<_>>();
    let expected = projection::digest(&values).unwrap();
    assert_eq!(schema.returned_digest(&returned).unwrap(), expected);
    for column in ["HasReplicaId", "Metrics"] {
        let mut corrupt = returned.clone();
        let index = schema.columns().iter().position(|candidate| candidate.name == column).unwrap();
        corrupt[index] = if column == "HasReplicaId" {
            json!(true)
        } else {
            let mut metrics = metrics.clone();
            metrics[3]["describes_subject"] = json!(true);
            json!(metrics.to_string())
        };
        assert_ne!(schema.returned_digest(&corrupt).unwrap(), expected);
    }
}

#[test]
fn wait_counter_projection_preserves_unknown_reset_and_exact_cumulative_totals() {
    use culprit_protocol::wait_semantics::WaitCounterObservation;
    let native = WaitCounterObservation {
        mechanism: None,
        source: "database_waits".into(),
        wait_type: "LCK_M_X".into(),
        scope: culprit_model::MeasurementScope::Database,
        reset: culprit_model::time::ResetMarker::Unknown,
        waiting_tasks_count: culprit_model::Counter::new(9_007_199_254_740_993),
        wait_time_ms: culprit_model::Counter::new(101),
        signal_wait_time_ms: culprit_model::Counter::new(7),
        max_wait_time_ms: culprit_model::Counter::new(23),
    };
    assert!(native.is_valid());
    let projected = wire(
        &Schema::from_logical(culprit_evidence::analytical::schema::samples::wait_counters(&[]).unwrap()).unwrap(),
        &TelemetryRecord::WaitCounter(native),
    );
    assert_eq!(projected["ResetKind"], "unknown");
    assert_eq!(projected["HasResetValue"], false);
    assert_eq!(projected["WaitingTasks"], "9007199254740993");
    assert_eq!(projected["WaitTimeMs"], "101");
    assert_eq!(projected["SignalWaitTimeMs"], "7");
    assert_eq!(projected["MaxWaitTimeMs"], "23");
}

#[test]
fn settings_keep_configured_active_and_absent_default_values_separate() {
    use culprit_core::telemetry::*;
    let native = SettingObservation {
        source: "configuration".into(),
        namespace: "database".into(),
        name: "MAXDOP".into(),
        scope: culprit_model::MeasurementScope::Database,
        nature: SettingNature::Configuration,
        value: Some("0".into()),
        value_in_use: Some("2".into()),
        value_for_secondary: None,
        unit: None,
        native_context: None,
        native_source: None,
        pending_restart: None,
        native_is_default: None,
        default_value: None,
        default_source: SettingDefaultSource::Unknown,
    };
    assert!(native.is_valid());
    let projected = wire(
        &Schema::from_logical(culprit_evidence::analytical::schema::samples::settings(&[]).unwrap()).unwrap(),
        &TelemetryRecord::Setting(native),
    );
    assert_eq!(projected["ConfiguredValue"], "0");
    assert_eq!(projected["ActiveValue"], "2");
    assert_eq!(projected["HasConfiguredValue"], true);
    assert_eq!(projected["HasDefaultValue"], false);
    assert!(projected["NativeIsDefault"].is_null());
    assert_eq!(projected["DefaultSource"], "unknown");
}

#[tokio::test]
async fn raw_tuning_plan_scopes_roundtrip_and_cannot_change_under_existing_receipts() {
    use culprit_core::evidence::Envelope;

    use culprit_core::telemetry::ExportedRecord;
    use culprit_evidence::delivery::recovery::reopen;
    use culprit_model::error_detail::DeliveryProblem;
    use culprit_protocol::TelemetryStream;
    let catalog = culprit_store_adx::catalog::SchemaCatalog::new().unwrap();
    let schema = catalog.get(TelemetryStream::TuningObservations).unwrap();
    let (source, records) = crate::capture_fixtures::tuning::tuning_scope_evidence();
    let recovery = crate::capture_fixtures::Recovery::capture("adx:test", catalog.digest(), source, records.clone(), 2);
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let batch = &range.manifest().batches[0];
    let envelope = Envelope::committed(&range, &batch.batch_id).unwrap();
    let mut native_keys = std::collections::BTreeSet::new();
    for (index, record) in records.into_iter().enumerate() {
        let row = ExportedRecord::new(&range.manifest().source, &range.manifest().capture, record).unwrap();
        assert!(native_keys.insert(row.record_id.clone()), "scope changes cannot merge native plan references");
        let input = envelope.input(index + 1, &row).unwrap();
        let values = schema.project(&input).unwrap();
        let encoded: Value = serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap();
        let returned = crate::adapter_conformance::adx::test_support::returned(schema, &encoded);
        crate::capture_fixtures::tuning::assert_tuning_scope_projection(
            &row,
            &schema.logical_values(&returned).unwrap(),
        );
        let expected = projection::digest(&values).unwrap();
        assert_eq!(schema.returned_digest(&returned).unwrap(), expected);
        let column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
        let mut changed = returned;
        let mut details: Value = serde_json::from_str(changed[column].as_str().unwrap()).unwrap();
        details["plan_scope"] = json!({"kind":"replica-group","id":"99"});
        changed[column] = json!(details.to_string());
        assert_ne!(schema.returned_digest(&changed).unwrap(), expected);
        let mut forged = row;
        crate::capture_fixtures::tuning::change_tuning_plan_scope(&mut forged);
        assert_eq!(
            envelope.input(index + 1, &forged).unwrap_err().detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity))
        );
    }
}

mod derived_diagnoses;
