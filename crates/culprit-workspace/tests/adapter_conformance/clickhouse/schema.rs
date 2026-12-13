use culprit_evidence::analytical::{
    RowProjection,
    projection::{self, ScalarType},
    schema::{Field, LogicalSchema, ProjectedRow},
};
use culprit_store_clickhouse::schema::*;
use serde_json::Value;
use serde_json::json;
/// The native response returns DateTime64(9) values as signed epoch nanoseconds.
fn native_timestamp_nanos(value: &Value) -> i64 {
    chrono::DateTime::parse_from_rfc3339(value.as_str().expect("timestamp fixture"))
        .expect("RFC 3339 fixture")
        .timestamp_nanos_opt()
        .expect("DateTime64(9) fixture")
}

fn schema() -> Schema {
    Schema::new(
        LogicalSchema::new(
            "ScalarFixture",
            [
                Field::required("Counter", ScalarType::ExactCounter),
                Field::optional("Label", ScalarType::String),
                Field::required("At", ScalarType::Timestamp),
                Field::required("Details", ScalarType::JsonContainer),
            ],
        )
        .unwrap(),
    )
    .unwrap()
}
#[test]
fn verification_casts_keep_native_columns_visible_to_filters_and_sorting() {
    let schema = schema();
    let native_names = schema.columns().iter().map(|c| c.name.as_str()).collect::<Vec<_>>();
    let projection = schema.verification_projection();
    for (native, output) in schema.columns().iter().zip(schema.verification_columns()) {
        if matches!(native.kind, ScalarType::Timestamp | ScalarType::ExactCounter) {
            assert!(!native_names.contains(&output.name.as_str()));
            assert!(projection.contains(&format!(" AS {}", quote(&output.name))));
        } else {
            assert_eq!(output.name, native.name);
        }
    }
}

#[test]
fn nullable_columns_require_a_producer_and_a_distinct_schema_digest() {
    use culprit_model::{error::ErrorDetail, error_detail::DeliveryProblem};
    let label_schema = |field| {
        let logical = LogicalSchema::new("LabelFixture", [Field::required("RowId", ScalarType::Long), field]).unwrap();
        Schema::new(logical).unwrap()
    };
    let nullable = label_schema(Field::optional("Label", ScalarType::String));
    let required = label_schema(Field::required("Label", ScalarType::String));
    assert_ne!(nullable.digest(), required.digest());
    let missing = ProjectedRow::from_cells([("RowId", json!(1))]).unwrap();
    assert_eq!(nullable.project(&missing).unwrap_err().detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    let unknown = ProjectedRow::from_cells([("RowId", json!(1)), ("Label", Value::Null)]).unwrap();
    assert_eq!(nullable.project(&unknown).unwrap(), [json!(1), Value::Null]);
    assert!(required.project(&unknown).is_err());
}

fn scalar_input(label: Value, at: &str) -> ProjectedRow {
    ProjectedRow::from_cells([
        ("Counter", json!("18446744073709551615")),
        ("Label", label),
        ("At", json!(at)),
        ("Details", json!({"unicode":"字段","n":1})),
    ])
    .unwrap()
}

#[test]
fn logical_nulls_exact_counters_and_nanoseconds_survive_the_native_layout() {
    let schema = schema();
    let at = "2026-11-11T10:00:00.123456789+02:00";
    let input = scalar_input(Value::Null, at);
    let values = schema.project(&input).unwrap();
    let encoded: Value = serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap();
    assert!(encoded["Label"].is_null());
    assert!(encoded.get("HasLabel").is_none());
    assert_eq!(encoded["Counter"], "18446744073709551615");
    assert_eq!(encoded["At"], "2026-11-11T08:00:00.123456789Z");
    assert_eq!(Schema::column_type(&schema.columns()[1]), "Nullable(String)");
    let returned = vec![
        json!("18446744073709551615"),
        Value::Null,
        json!(native_timestamp_nanos(&values[2]).to_string()),
        encoded["Details"].clone(),
    ];
    assert_eq!(schema.returned_digest(&returned).unwrap(), projection::digest(&values).unwrap());
    let empty = scalar_input(json!(""), at);
    assert_ne!(projection::digest(&values).unwrap(), projection::digest(&schema.project(&empty).unwrap()).unwrap());
    let mut altered = returned;
    altered[2] = json!((native_timestamp_nanos(&values[2]) - 1).to_string());
    assert_ne!(schema.returned_digest(&altered).unwrap(), projection::digest(&values).unwrap());
}
#[test]
fn unrepresentable_dates_and_bad_returned_types_fail_instead_of_wrapping() {
    for at in ["1500-01-01T00:00:00Z", "2500-01-01T00:00:00Z", "2026-11-11T08:00:00"] {
        assert!(schema().project(&scalar_input(Value::Null, at)).is_err());
    }
    assert!(schema().returned_digest(&[json!("1"), Value::Null, json!("not-a-clock"), json!("{}")]).is_err());
    assert!(schema().returned_digest(&[json!("1")]).is_err());
}
#[test]
fn every_stream_has_one_physical_schema_without_adx_presence_columns() {
    let catalog = culprit_store_clickhouse::catalog::SchemaCatalog::new().unwrap();
    assert_eq!(
        catalog.schemas().count(),
        culprit_protocol::TelemetryStream::ALL.into_iter().filter(|stream| stream.delivery_required()).count()
    );
    for (_, schema) in catalog.schemas() {
        assert!(schema.columns().iter().all(|column| !column.name.starts_with("Has")));
        assert_eq!(schema.columns().len(), schema.verification_columns().len());
    }
    assert!(catalog.get(culprit_protocol::TelemetryStream::DiagnosticCheckpoints).is_err());
}

#[tokio::test]
async fn recovered_shared_resources_preserve_subject_and_scope_in_the_clickhouse_projection() {
    use crate::capture_fixtures::Recovery;
    use crate::common::collector::shared_resource;
    use culprit_core::evidence::Envelope;
    use culprit_evidence::delivery::recovery::reopen;
    use culprit_model::identity::SharedResourceKind;
    use culprit_protocol::TelemetryStream;
    let catalog = culprit_store_clickhouse::catalog::SchemaCatalog::new().unwrap();
    let schema = catalog.get(TelemetryStream::ResourceSamples).unwrap();
    for kind in
        [SharedResourceKind::Instance, SharedResourceKind::Pool, SharedResourceKind::Cluster, SharedResourceKind::Node]
    {
        let (source, record) = shared_resource(kind, "namespace-a");
        let recovery = Recovery::capture("clickhouse:test", catalog.digest(), source, vec![record.clone()], 2);
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let batch = &range.manifest().batches[0];
        let row =
            culprit_core::telemetry::ExportedRecord::new(&range.manifest().source, &range.manifest().capture, record)
                .unwrap();
        let input = Envelope::committed(&range, &batch.batch_id).unwrap().input(1, &row).unwrap();
        let values = schema.project(&input).unwrap();
        let encoded: Value = serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap();
        assert_eq!(encoded["ResourceId"], range.manifest().source.target.telemetry_id().unwrap());
        assert_eq!(encoded["ResourceKind"], serde_json::to_value(kind).unwrap());
        let metrics: Value = serde_json::from_str(encoded["Metrics"].as_str().unwrap()).unwrap();
        assert_eq!(metrics[0]["describes_subject"], true);
        let returned = schema
            .columns()
            .iter()
            .zip(&values)
            .map(|(column, value)| match column.kind {
                ScalarType::Timestamp if !value.is_null() => json!(native_timestamp_nanos(value).to_string()),
                _ => encoded[&column.name].clone(),
            })
            .collect::<Vec<_>>();
        assert_eq!(schema.returned_digest(&returned).unwrap(), projection::digest(&values).unwrap());
        let (other, _) = shared_resource(kind, "namespace-b");
        let resource = schema.columns().iter().position(|column| column.name == "ResourceId").unwrap();
        let mut changed = returned;
        changed[resource] = json!(other.target.telemetry_id().unwrap());
        assert_ne!(schema.returned_digest(&changed).unwrap(), projection::digest(&values).unwrap());
    }
}

#[tokio::test]
async fn raw_tuning_plan_scopes_roundtrip_and_cannot_change_under_existing_receipts() {
    use culprit_core::evidence::Envelope;

    use culprit_core::telemetry::ExportedRecord;
    use culprit_evidence::delivery::recovery::reopen;
    use culprit_model::error_detail::DeliveryProblem;
    use culprit_protocol::TelemetryStream;
    let catalog = culprit_store_clickhouse::catalog::SchemaCatalog::new().unwrap();
    let schema = catalog.get(TelemetryStream::TuningObservations).unwrap();
    let (source, records) = crate::capture_fixtures::tuning::tuning_scope_evidence();
    let recovery =
        crate::capture_fixtures::Recovery::capture("clickhouse:test", catalog.digest(), source, records.clone(), 2);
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
        let returned = schema
            .columns()
            .iter()
            .zip(&values)
            .map(|(column, value)| match column.kind {
                ScalarType::Timestamp if !value.is_null() => json!(native_timestamp_nanos(value).to_string()),
                _ => encoded[&column.name].clone(),
            })
            .collect::<Vec<_>>();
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
