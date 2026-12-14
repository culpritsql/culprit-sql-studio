use super::{
    CollectionDescription, ExportedRecord, NativeSettingsContext, NativeSettingsFormat, ObjectDefinitionFact,
    ObjectDefinitionRecord, ResourceMeasurement, RuntimeMeasurement, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, StateSnapshotDescription, TelemetryRecord,
};
use crate::telemetry::NativeDataset;
use culprit_model::{
    CaptureIdentity,
    catalog::{CatalogExpression, NativeCatalogDefinition},
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity},
    plan::{DefinitionPayload, digest},
    resources::DataIoAccounting,
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey,
        RuntimeMetricUnit, StatementReferences, WaitMeasurement,
    },
    time::{SourceContinuity, TelemetryInterval},
    workload::StatementOrigin,
};
use culprit_mssql::catalog::check_constraints::MssqlCheckConstraint;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, PlanDefinition, QueryDefinition};
use culprit_protocol::{
    CollectionTarget, DeadlockEvent, EventHistoryDescription, NativeReadContext, QueryHistoryDescription,
    QueryHistoryPopulationBinding, SampleHistoryDescription, SourcePartition, StatementCounter, StatementCounterSample,
};

fn reference(id: &str) -> NativeDefinitionReference {
    NativeDefinitionReference { native: NativeIdentity::new(id), definition_id: Some(digest(id.as_bytes())) }
}
fn runtime() -> RuntimeMeasurement {
    RuntimeMeasurement {
        key: NativeMeasurementKey {
            cohort: None,
            native: NativeIdentity::new("native-row"),
            references: StatementReferences { query: Some(reference("query")), plan: None },
        },
        executions: "9007199254740993".into(),
        metrics: vec![RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, 1.25)],
        page_server_reads: None,
        first_execution_at: None,
        last_execution_at: None,
    }
}
#[test]
fn planless_measurements_preserve_unknown_metrics_and_native_units() {
    let mut row = runtime();
    assert!(row.is_valid() && row.key.references.is_resolved());
    assert!(row.metric(&RuntimeMetricKey::CpuTime).is_none());
    row.metrics.push(RuntimeMetric::average(
        RuntimeMetricKey::LogicalReads,
        RuntimeMetricUnit::Pages { bytes_per_page: 16384 },
        7.0,
    ));
    assert!(row.is_valid());
    let encoded = serde_json::to_value(&row).unwrap();
    assert_eq!(encoded["executions"], "9007199254740993");
    assert!(encoded["key"]["references"]["plan"].is_null());
    assert_eq!(encoded["metrics"][1]["unit"]["bytes_per_page"], 16384);
    assert_eq!(serde_json::from_value::<RuntimeMeasurement>(encoded).unwrap(), row);
}
#[test]
fn invalid_or_ambiguous_metrics_cannot_enter_an_export() {
    let row = runtime();
    for unit in [RuntimeMetricUnit::Count, RuntimeMetricUnit::Pages { bytes_per_page: 0 }] {
        let mut changed = row.clone();
        changed.metrics[0].unit = unit;
        assert!(!changed.is_valid());
    }
    for value in [f64::NAN, f64::INFINITY, -1.0] {
        let mut changed = row.clone();
        changed.metrics[0].average = Some(value);
        assert!(!changed.is_valid());
    }
    let mut duplicate = row.clone();
    duplicate.metrics.push(row.metrics[0].clone());
    assert!(!duplicate.is_valid());
    let mut resolved_plan_without_query = row;
    resolved_plan_without_query.key.references = StatementReferences { query: None, plan: Some(reference("plan")) };
    assert!(!resolved_plan_without_query.is_valid());
}
#[test]
fn native_identity_is_canonical_but_its_qualifiers_are_not_interpreted() {
    let a = NativeIdentity::new("opaque").qualified("userid", "17").qualified("dbid", "42");
    let b = NativeIdentity::new("opaque").qualified("dbid", "42").qualified("userid", "17");
    assert_eq!(serde_json::to_vec(&a).unwrap(), serde_json::to_vec(&b).unwrap());
    assert!(a.is_valid());
    assert!(!a.qualified("dbid", "").is_valid());
    assert!(!NativeIdentity::new("id").qualified("bad\nname", "value").is_valid());
}
#[test]
fn source_dimensions_are_explicit_and_do_not_require_replica_groups() {
    let mut history = QueryHistoryDescription {
        acquisition_owner: None,
        population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
        population_catalog: None,
        waits: None,
        interval: TelemetryInterval {
            native_id: "interval".into(),
            from: "2020-01-01T00:00:00Z".into(),
            until: "2020-01-01T01:00:00Z".into(),
        },
        dimensions: Default::default(),
        native_properties: Default::default(),
    };
    assert!(history.is_valid());
    history.dimensions.insert("node".into(), vec!["primary".into(), "secondary".into()]);
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "sample",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(history.clone()),
    };
    let mut key = runtime().key;
    assert!(!source.accepts_measurement(&key));
    key.native.qualifiers.insert("node".into(), "primary".into());
    assert!(source.accepts_measurement(&key));
    key.native.qualifiers.insert("node".into(), "invented".into());
    assert!(!source.accepts_measurement(&key));
    history.dimensions.insert("node".into(), vec!["primary".into(), "primary".into()]);
    assert!(!history.is_valid());
}
#[test]
fn query_only_records_get_stable_native_ids_but_unresolved_queries_do_not() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "sample",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            acquisition_owner: None,
            population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
            population_catalog: None,
            waits: None,
            interval: TelemetryInterval {
                native_id: "1".into(),
                from: "2020-01-01T00:00:00Z".into(),
                until: "2020-01-01T01:00:00Z".into(),
            },
            dimensions: Default::default(),
            native_properties: Default::default(),
        }),
    };
    let capture = CaptureIdentity { observation_id: "capture".into(), revision: None };
    let row = runtime();
    let first = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::QueryRuntime(row.clone()),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    assert!(first.record_id.is_some());
    let mut correction = row.clone();
    correction.executions = "19".into();
    correction.key.references.query.as_mut().unwrap().definition_id = Some(digest(b"another-definition"));
    let second = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::QueryRuntime(correction),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    assert_eq!(
        first.record_id, second.record_id,
        "definition resolution and corrections must not create a second native row"
    );
    let mut unresolved = row;
    unresolved.key.references.query.as_mut().unwrap().definition_id = None;
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::QueryRuntime(unresolved),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .unwrap()
        .record_id
        .is_none()
    );
}
#[test]
fn cumulative_statement_counters_preserve_exact_values_and_reset_uncertainty() {
    let sample = StatementCounterSample {
        member: None,
        scope: culprit_model::MeasurementScope::Database,
        distributions: vec![],
        identity: NativeQueryIdentity {
            query_id: "fingerprint".into(),
            qualifiers: [("userid".into(), "17".into())].into(),
        },
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T00:00:00Z").unwrap(),
        reset: culprit_model::time::ResetMarker::Unknown,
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
        ],
    };
    assert!(sample.is_valid());
    let encoded = serde_json::to_value(&sample).unwrap();
    assert_eq!(encoded["totals"][0]["total"]["value"], "9007199254740993");
    assert_eq!(serde_json::from_value::<StatementCounterSample>(encoded).unwrap(), sample);
    let mut reset = sample.clone();
    reset.reset = culprit_model::time::ResetMarker::Generation("new-epoch".into());
    assert!(reset.is_valid());
    assert_eq!(sample.key().unwrap(), reset.key().unwrap(), "reset evidence changes the sample, not its native query");
    reset.totals[0].total = MeasurementValue::Real(1.5);
    assert!(!reset.is_valid(), "execution counts must stay exact integers");
}

#[test]
fn native_picosecond_totals_keep_exact_precision_and_node_scope() {
    let sample = StatementCounterSample {
        member: culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef"),
        identity: NativeQueryIdentity { query_id: "digest".into(), qualifiers: Default::default() },
        scope: culprit_model::MeasurementScope::Node,
        observed_at: culprit_model::UtcInstant::parse("2026-11-11T00:00:00Z").unwrap(),
        reset: culprit_model::time::ResetMarker::Unknown,
        totals: vec![StatementCounter {
            key: RuntimeMetricKey::Duration,
            unit: RuntimeMetricUnit::Picoseconds,
            total: MeasurementValue::count(u64::MAX),
        }],
        distributions: vec![],
    };
    assert!(sample.is_valid());
    let encoded = serde_json::to_value(&sample).unwrap();
    assert_eq!(encoded["scope"], "node");
    assert_eq!(encoded["totals"][0]["unit"]["kind"], "picoseconds");
    assert_eq!(encoded["totals"][0]["total"]["value"], u64::MAX.to_string());
    assert_eq!(serde_json::from_value::<StatementCounterSample>(encoded).unwrap(), sample);
}

#[test]
fn sql_markers_in_literals_never_change_statement_provenance() {
    let roster = culprit_portable_roster::builtin_roster();
    for id in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::YUGABYTE,
    ] {
        let grammar = crate::test_support::engine(&roster, &id).grammar();
        assert_eq!(
            StatementOrigin::from_sql_for_grammar("SELECT '/* culprit:monitor */'", grammar).0,
            StatementOrigin::Application
        );
        assert_eq!(
            StatementOrigin::from_sql_for_grammar("/* culprit */ SELECT 1", grammar).0,
            StatementOrigin::Culprit
        );
        let sql = format!("/* culprit:monitor */ /* culprit:template:{} */ SELECT 1", digest(b"template"));
        assert_eq!(
            StatementOrigin::from_sql_for_grammar(&sql, grammar),
            (StatementOrigin::CulpritMonitoring, Some(culprit_model::Digest::sha256(b"template")))
        );
    }
}

#[test]
fn native_aggregate_precision_and_fractional_wait_units_are_preserved() {
    // Providers may expose average and extrema at different native precision.
    let metric = RuntimeMetric {
        minimum: Some(MeasurementValue::Real(1.0)),
        maximum: Some(MeasurementValue::Real(1.0)),
        ..RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Microseconds, 1.25)
    };
    assert!(metric.is_valid());
    let mut wait = WaitMeasurement {
        key: runtime().key,
        category: "native-io".into(),
        unit: RuntimeMetricUnit::Seconds,
        total: MeasurementValue::Real(0.000125),
        average: None,
        minimum: None,
        maximum: None,
        last: None,
        standard_deviation: None,
        category_description: None,
        outcome_description: None,
    };
    assert!(wait.is_valid());
    let encoded = serde_json::to_value(&wait).unwrap();
    assert_eq!(encoded["total"]["value"], 0.000125);
    wait.unit = RuntimeMetricUnit::Count;
    assert!(!wait.is_valid());
}

#[test]
fn validation_precedence_export_rejects_foreign_stream_before_reading_row_instants() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = CollectionDescription {
        partition: SourcePartition::Target,
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "shop",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Settings,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T01:00:00Z".into(),
            records: 0,
            sources: vec![],
        }),
    };
    let mut row = runtime();
    row.first_execution_at = Some("invalid instant".into());
    row.executions = "-1".into();
    let invalid_time = row.canonicalize_instants().unwrap_err();
    let error = TelemetryRecord::QueryRuntime(row)
        .into_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
        .err()
        .unwrap();
    assert_eq!(error.detail, CollectionStop::InvalidPage.error().detail);
    assert_ne!(error.diagnostic(), invalid_time.diagnostic());
    assert_eq!(error.diagnostic().unwrap().locator(), Some("telemetry.export.stream_allowed"));
}

#[test]
fn export_refusals_distinguish_payload_identity_and_normalized_row() {
    let fixture_roster = culprit_portable_roster::builtin_roster();
    let postgres = crate::test_support::engine(&fixture_roster, &culprit_portable_roster::engine_ids::POSTGRES);
    let mut expected = [
        "e95eab078fcdcc250600d6d95fbbd367dfdfe8c90857effbca8357c319242fa7",
        "93066cec23b0f7d9dedc98eda15e1a7b3790096aed44be4eb0d53f8752b9f93d",
    ]
    .into_iter();
    let identity = NativeQueryIdentity { query_id: "query".into(), qualifiers: Default::default() };
    let source = CollectionDescription {
        partition: SourcePartition::Target,
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "shop",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            interval: TelemetryInterval {
                native_id: "interval".into(),
                from: "2020-01-01T00:00:00Z".into(),
                until: "2020-01-01T01:00:00Z".into(),
            },
            acquisition_owner: None,
            population_binding: QueryHistoryPopulationBinding::Unknown,
            population_catalog: None,
            waits: None,
            dimensions: Default::default(),
            native_properties: Default::default(),
        }),
    };
    let definition = QueryDefinition {
        id: identity.definition_id(&source).unwrap(),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        identity,
        variant_family: None,
        context: Default::default(),
        context_available: false,
        source_text_bytes: None,
        sql: culprit_model::plan::DefinitionPayload::sql_with_grammar("select 1", postgres.grammar()),
    };
    let mut corrupt = definition.clone();
    let DefinitionPayload::Available { sha256, .. } = &mut corrupt.sql else { unreachable!() };
    *sha256 = culprit_model::Digest::sha256(b"other payload");
    corrupt.id = digest(b"other query");
    let wrong_identity = QueryDefinition { id: corrupt.id.clone(), ..definition.clone() };
    let invalid_row = QueryDefinition {
        monitoring_template_id: Some(digest(b"unexpected monitoring identity")),
        ..definition.clone()
    };
    let plan_identity = NativePlanIdentity {
        query: definition.identity.clone(),
        plan_id: "plan".into(),
        qualifiers: Default::default(),
    };
    let plan = PlanDefinition {
        id: plan_identity.definition_id(&source).unwrap(),
        identity: plan_identity,
        query_definition_id: Some(definition.id.clone()),
        engine_version: None,
        native_properties: Default::default(),
        source_text_bytes: None,
        plan: crate::telemetry::plan_in("plan", postgres.plan_policy()),
    };
    let foreign_query = PlanDefinition { query_definition_id: Some(digest(b"other query")), ..plan.clone() };
    let foreign_plan = PlanDefinition { id: digest(b"other plan"), ..foreign_query.clone() };

    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let foreign = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let capture = CaptureIdentity { observation_id: "capture".into(), revision: None };
    for record in [TelemetryRecord::QueryDefinition(definition), TelemetryRecord::PlanDefinition(plan)] {
        let scoped = ExportedRecord::new_in(&source, &capture, record.clone(), owner).unwrap();
        assert_eq!(culprit_model::plan::digest(&serde_json::to_vec(&scoped).unwrap()), expected.next().unwrap());
        assert!(ExportedRecord::new_in(&source, &capture, record, foreign).is_err());
    }
    let mut invalid_instants = runtime();
    invalid_instants.first_execution_at = Some("invalid instant".into());
    let mut restricted_source = source.clone();
    let SourceObservation::QueryHistory(restricted) = &mut restricted_source.observation else { unreachable!() };
    restricted.dimensions.insert("node".into(), vec!["required".into()]);
    let waits = WaitMeasurement {
        key: runtime().key,
        category: "native-io".into(),
        unit: RuntimeMetricUnit::Seconds,
        total: MeasurementValue::Real(0.1),
        average: None,
        minimum: None,
        maximum: None,
        last: None,
        standard_deviation: None,
        category_description: None,
        outcome_description: None,
    };
    let mut rules = std::collections::BTreeSet::new();
    for (record, source, rule) in [
        (TelemetryRecord::QueryDefinition(corrupt), &source, "telemetry.export.definition_payloads_valid"),
        (TelemetryRecord::QueryDefinition(wrong_identity), &source, "telemetry.export.query_definition_matches_source"),
        (TelemetryRecord::QueryDefinition(invalid_row), &source, "telemetry.export.normalized_record_valid"),
        (TelemetryRecord::PlanDefinition(foreign_plan), &source, "telemetry.export.plan_definition_id_matches"),
        (TelemetryRecord::PlanDefinition(foreign_query), &source, "telemetry.export.plan_query_definition_id_matches"),
        (
            TelemetryRecord::QueryRuntime(invalid_instants),
            &restricted_source,
            "telemetry.export.runtime_instants_valid",
        ),
        (TelemetryRecord::QueryRuntime(runtime()), &restricted_source, "telemetry.export.runtime_measurement_matches"),
        (TelemetryRecord::QueryWaits(waits), &restricted_source, "telemetry.export.waits_measurement_matches"),
    ] {
        let error = record
            .into_export(source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .err()
            .unwrap();
        let actual = error.diagnostic().unwrap().locator().unwrap();
        assert_eq!(actual, rule);
        assert!(rules.insert(actual.to_owned()), "{actual}");
    }
    assert!(expected.next().is_none());
}

#[test]
fn export_checks_history_instants_before_native_history_membership() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = CollectionDescription {
        partition: SourcePartition::Target,
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "shop",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::EventHistory {
            history: EventHistoryDescription {
                from: "2020-01-01T00:00:00Z".into(),
                until: "2020-01-01T01:00:00Z".into(),
                observed_at: "2020-01-01T01:00:00Z".into(),
                retained_from: None,
                history_complete: false,
                unavailable_error: None,
            },
            scope: None,
        },
    };
    let event = DeadlockEvent {
        position: digest(b"native position"),
        file_id: digest(b"native file"),
        file_offset: "0".into(),
        graph_ordinal: 0,
        at: "2020-01-01T01:00:00Z".into(),
        processes: vec![],
        resources: vec![],
        pattern: culprit_model::deadlock::DeadlockPattern::Cycle,
    };
    let invalid_time = DeadlockEvent { at: "unparseable".into(), ..event.clone() };
    let sample_source = CollectionDescription {
        observation: SourceObservation::retained_samples(SampleHistoryDescription {
            from: "2020-01-01T00:00:00Z".into(),
            until: "2020-01-01T01:00:00Z".into(),
            observed_at: "2020-01-01T01:00:00Z".into(),
            available_from: None,
            available_until: None,
            expected_samples: 0,
            nominal_period_ms: None,
        }),
        ..source.clone()
    };
    let sample = ResourceMeasurement {
        data_io_accounting: DataIoAccounting::Unknown,
        at: "2020-01-01T02:00:00Z".into(),
        replica_id: None,
        replica_role: None,
        metrics: vec![],
    };
    let invalid_sample_time = ResourceMeasurement { at: "unparseable".into(), ..sample.clone() };
    let mut seen = std::collections::BTreeSet::new();
    for (record, source, expected) in [
        (TelemetryRecord::Deadlock(invalid_time), &source, "telemetry.export.deadlock_time_valid"),
        (TelemetryRecord::Deadlock(event), &source, "telemetry.export.deadlock_matches_history"),
        (TelemetryRecord::from(invalid_sample_time), &sample_source, "telemetry.export.resource_sample_time_valid"),
        (TelemetryRecord::from(sample), &sample_source, "telemetry.export.retained_resource_sample_in_bounds"),
    ] {
        let error = record
            .into_export(source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .err()
            .unwrap();
        let actual = error.diagnostic().unwrap().locator().unwrap();
        assert_eq!(actual, expected);
        assert!(seen.insert(actual.to_owned()), "{actual}");
    }
}

#[test]
fn scoped_export_checks_the_dataset_and_record_owner_before_normalizing() {
    use crate::facts::{EngineFact, MssqlFact};

    let ms_identity = |object_id| MssqlObjectIdentity {
        database_id: 7,
        object_id,
        created_without_offset: "2026-10-11T12:00:00".into(),
    };
    let mssql_roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql = mssql_roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let pg_roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let pg = pg_roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let source_name = "sample-constraints";
    let source = |owner: culprit_model::ResolvedEngine, dataset| CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(owner.id(), "sample", "fixture.invalid", 1234, None)
            .into(),
        partition: SourcePartition::Target,
        source: source_name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2026-10-11T12:00:00Z".into(),
            observed_until: "2026-10-11T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(source_name.into(), 1)],
        }),
    };
    let catalog_record =
        |fact| TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(source_name.into(), fact).unwrap());
    let native_row = catalog_record(ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlCheckConstraint(
        Box::new(MssqlCheckConstraint {
            identity: ms_identity(11),
            schema: "sample".into(),
            name: "positive_total".into(),
            modified_without_offset: "2026-10-11T12:00:00".into(),
            parent: ms_identity(4),
            parent_schema: "sample".into(),
            parent_table: "orders".into(),
            parent_column_id: 0,
            definition: CatalogExpression::sql_for_grammar("total > 0", mssql.grammar(), 128),
            disabled: false,
            trusted: true,
            not_for_replication: false,
            system_named: false,
            uses_database_collation: false,
        }),
    ))));
    let portable_row = catalog_record(ObjectDefinitionFact::NativeCatalog(Box::new(NativeCatalogDefinition {
        identity: NativeIdentity::new("sample-table"),
        object_type: "table".into(),
        properties: Default::default(),
        definition: None,
        predicate: None,
    })));
    let capture = CaptureIdentity { observation_id: "capture".into(), revision: None };
    let matched = source(mssql, SnapshotDataset::CheckConstraints);
    let exported = ExportedRecord::new_in(&matched, &capture, native_row.clone(), mssql).unwrap();
    assert_eq!(exported.payload_sha256().unwrap(), "1d47e247bb7fc1cd3304ecd1c05486e248ab9c5c3f91f44502e4476d8cc985fd");

    for mut broken in [matched.clone(), source(pg, SnapshotDataset::CheckConstraints)] {
        broken.partition = SourcePartition::InstanceLocal { member: None, epoch: Some(String::new()) };
        assert!(!broken.partition.is_valid_for(&broken.target));
        let expected = CollectionStop::InvalidPage.error();
        for owner in [pg, mssql] {
            let refused = ExportedRecord::new_in(&broken, &capture, native_row.clone(), owner).err().unwrap();
            assert_eq!(refused.code, expected.code);
            assert_eq!(refused.detail, expected.detail);
            assert_eq!(refused.diagnostic().unwrap().locator(), Some("telemetry.export.source_partition_valid"));
        }
    }

    let wrong = [
        (source(pg, SnapshotDataset::CheckConstraints), native_row),
        (source(pg, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))), portable_row),
    ];
    assert_eq!(ExportedRecord::new(&matched, &capture, exported.record.clone()).unwrap(), exported);
    for (source, row) in wrong {
        for result in
            [ExportedRecord::new_in(&source, &capture, row.clone(), pg), ExportedRecord::new(&source, &capture, row)]
        {
            let refused = result.expect_err("the source and native row must agree on their owner");
            assert_eq!(refused.diagnostic().unwrap().locator(), Some("telemetry.export.owner_matches_capture"));
        }
    }
}

#[test]
fn export_checks_conflicting_observation_carriers_before_admitting_owners() {
    use crate::facts::{EngineFact, MssqlFact};

    let postgres = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES])
        .unwrap()
        .require(&culprit_portable_roster::engine_ids::POSTGRES)
        .unwrap();
    let mssql = culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let target: CollectionTarget = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "fixture",
        "fixture.invalid",
        5432,
        None,
    )
    .into();
    let at = "2026-10-11T12:00:00Z";
    let until = "2026-10-11T12:00:01Z";
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Settings,
        observed_from: at.into(),
        observed_until: until.into(),
        records: 0,
        sources: vec![StateSourceCoverage::collected("settings".into(), 0)],
    };
    let foreign_scope = EngineFact::Mssql(MssqlFact::ReadableSecondaryRecoveryScope);
    let mut source = CollectionDescription {
        target: target.clone(),
        partition: SourcePartition::Target,
        source: "settings".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::Acquisition {
                execution: Box::new(NativeReadContext {
                    target,
                    partition: SourcePartition::Target,
                    observed_from: at.into(),
                    observed_until: until.into(),
                    database_writable: Some(true),
                }),
                settings_context: Some(NativeSettingsContext {
                    format: NativeSettingsFormat::PostgresSettings,
                    version: "180006".into(),
                }),
            }),
            scope: Some(foreign_scope),
        },
    };
    let capture = CaptureIdentity { observation_id: "fixture".into(), revision: None };
    let record = TelemetryRecord::QueryRuntime(runtime());
    let expected = CollectionStop::InvalidPage.error();
    for engine in [postgres, mssql] {
        let error = ExportedRecord::new_in(&source, &capture, record.clone(), engine).unwrap_err();
        assert_eq!(error.code, expected.code);
        assert_eq!(error.detail, expected.detail);
        assert_eq!(error.diagnostic().unwrap().locator(), Some("telemetry.export.source_partition_valid"));
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
    }

    let SourceObservation::Snapshot { header, .. } = &mut source.observation else { unreachable!() };
    *header = None;
    let error = ExportedRecord::new_in(&source, &capture, record, postgres).unwrap_err();
    assert_eq!(error.diagnostic().unwrap().locator(), Some("telemetry.export.owner_matches_capture"));
}
