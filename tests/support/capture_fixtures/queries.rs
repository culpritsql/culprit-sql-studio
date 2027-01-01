//! One native query closure exercises both warehouse readers without provider-specific reconstruction.
use super::{CollectionDescription, RuntimeMeasurement, SourceObservation, TelemetryRecord};
use crate::capture_fixtures::fixture;
use culprit_model::{
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity},
    plan::DefinitionPayload,
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey,
        RuntimeMetricUnit, StatementReferences, WaitMeasurement,
    },
    time::TelemetryInterval,
    waits::WaitClass,
    workload::StatementOrigin,
};
use culprit_mssql::read_sources::query_store::QUERY_STORE;
use culprit_portable_roster::engine_ids;
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, PlanDefinition, QueryDefinition};
use culprit_protocol::{
    CollectionTarget, QueryHistoryDescription, QueryHistoryPopulationBinding,
    wait_semantics::{NativeWaitMeaning, QueryWaitSemantics, WaitCaptureCoverage, WaitCaptureState, WaitDisposition},
};

pub fn source() -> CollectionDescription {
    history_source(engine_ids::POSTGRES)
}

fn history_source(engine: culprit_model::EngineId) -> CollectionDescription {
    let (mut manifest, _) = fixture();
    let CollectionTarget::Database(database) = &mut manifest.source.target else { panic!("database fixture") };
    database.engine = engine.clone();
    // Only SQL Server has such a history, so there is no name to take for another engine.
    let name = if engine == engine_ids::MSSQL { QUERY_STORE.id } else { "native-history-fixture" };
    manifest.source.source = name.into();
    manifest.source.observation = SourceObservation::QueryHistory(QueryHistoryDescription {
        recording: culprit_protocol::IntervalRecording::Throughout,
        query_ids: culprit_protocol::QueryIdGeneration::InTarget,
        acquisition_owner: None,
        population_catalog: Some(culprit_protocol::runtime_population::NativeRuntimePopulationCatalog {
            membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
            source: name.into(),
            partitioned: false,
            requires_selection: false,
            populations: Vec::new(),
        }),
        population_binding: QueryHistoryPopulationBinding::Unpartitioned,
        waits: None,
        interval: TelemetryInterval {
            native_id: "native-period".into(),
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        unlisted: vec![],
        dimensions: Default::default(),
        native_properties: Default::default(),
    });
    manifest.source
}

pub fn query_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    query_evidence_for(engine_ids::POSTGRES)
}

/// One SQL Server statement under the ID that Query Store gave it.
pub fn query_store_evidence(query_id: &str) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let qualifiers = [("query_hash".into(), "00000000000000AB".into()), ("context_settings_id".into(), "3".into())];
    let identity = NativeQueryIdentity { query_id: query_id.into(), qualifiers: qualifiers.into() };
    query_evidence_of(engine_ids::MSSQL, identity)
}

fn query_evidence_for(engine: culprit_model::EngineId) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let qualifiers = [("userid".into(), "17".into()), ("context".into(), "native-context-2".into())];
    query_evidence_of(engine, NativeQueryIdentity { query_id: "native-query-17".into(), qualifiers: qualifiers.into() })
}

fn query_evidence_of(
    engine: culprit_model::EngineId,
    identity: NativeQueryIdentity,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (sql, plan, engine_version) = if engine == engine_ids::MSSQL {
        (super::object_definitions::SQL, super::object_definitions::ESTIMATED_PLAN, "16.0.1000.6")
    } else {
        assert_eq!(engine, engine_ids::POSTGRES);
        (
            "SELECT payload FROM public.orders WHERE customer_id=9264 AND note='fixture-private-literal'",
            r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#,
            "18.1",
        )
    };
    let roster = culprit_portable_roster::builtin_roster();
    let mut source = history_source(engine);
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history.dimensions.insert("execution_type".into(), vec!["0".into(), "3".into(), "4".into()]);
    let plan_identity = NativePlanIdentity {
        plan_id: "native-plan-42".into(),
        query: identity.clone(),
        qualifiers: [("generation".into(), "5".into())].into(),
    };
    let references = StatementReferences {
        query: Some(NativeDefinitionReference {
            native: identity.native(),
            definition_id: Some(identity.definition_id(&source).unwrap()),
        }),
        plan: Some(NativeDefinitionReference {
            native: plan_identity.native(),
            definition_id: Some(plan_identity.definition_id(&source).unwrap()),
        }),
    };
    let mut records = vec![
        TelemetryRecord::QueryDefinition(QueryDefinition {
            id: identity.definition_id(&source).unwrap(),
            identity,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            context: [("native-option".into(), "enabled".into())].into(),
            context_available: true,
            variant_family: None,
            source_text_bytes: Some(sql.len().to_string()),
            sql: DefinitionPayload::sql_with_grammar(sql, roster.require(&source.target.engine()).unwrap().grammar()),
        }),
        TelemetryRecord::PlanDefinition(PlanDefinition {
            id: plan_identity.definition_id(&source).unwrap(),
            identity: plan_identity,
            query_definition_id: references.query.as_ref().unwrap().definition_id.clone(),
            engine_version: Some(engine_version.into()),
            native_properties: [("native-plan-generation".into(), "5".into())].into(),
            source_text_bytes: None,
            plan: culprit_plans::redact::plan_in(plan, roster.require(&source.target.engine()).unwrap().plan_policy()),
        }),
    ];
    for outcome in ["0", "3", "4"] {
        let mut duration = RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Microseconds, 1.25);
        duration.minimum = Some(MeasurementValue::Real(0.0));
        duration.maximum = Some(MeasurementValue::Real(3.0));
        duration.standard_deviation = Some(0.5);
        records.push(TelemetryRecord::QueryRuntime(RuntimeMeasurement {
            key: NativeMeasurementKey {
                cohort: None,
                native: NativeIdentity::new(format!("native-runtime-{outcome}"))
                    .qualified("execution_type", outcome)
                    .qualified("native-stats-generation", "7"),
                references: references.clone(),
            },
            executions: culprit_model::Counter::new(9_007_199_254_740_993),
            metrics: vec![
                duration,
                RuntimeMetric::average(
                    RuntimeMetricKey::LogicalReads,
                    RuntimeMetricUnit::Pages { bytes_per_page: 16384 },
                    7.0,
                ),
                RuntimeMetric::average(
                    RuntimeMetricKey::TemporaryStorage,
                    RuntimeMetricUnit::Pages { bytes_per_page: 16384 },
                    1.25,
                ),
            ],
            page_server_reads: None,
            is_forced: None,
            first_execution_at: Some("2020-01-01T06:00:00.123456000Z".into()),
            last_execution_at: Some("2020-01-01T06:59:59.999999000Z".into()),
        }));
    }
    records.push(TelemetryRecord::QueryWaits(WaitMeasurement {
        key: NativeMeasurementKey {
            cohort: None,
            native: NativeIdentity::new("native-waits-1").qualified("execution_type", "0"),
            references,
        },
        category: "native-page-io".into(),
        unit: RuntimeMetricUnit::Microseconds,
        total: Some(MeasurementValue::count(9_007_199_254_740_993)),
        average: Some(1.25),
        minimum: Some(MeasurementValue::count(0)),
        maximum: None,
        last: Some(MeasurementValue::count(9_007_199_254_740_993)),
        standard_deviation: Some(0.75),
        category_description: Some("Native Page IO".into()),
        outcome_description: Some("Regular".into()),
    }));
    (source, records)
}

/// The selected child retains routing metadata without a parent runtime or dispatcher payload.
pub fn query_variant_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (source, mut records) = query_evidence();
    let TelemetryRecord::QueryDefinition(query) = &mut records[0] else { panic!("query definition") };
    let parent = NativeQueryIdentity {
        query_id: "native-parent-6".into(),
        qualifiers: [("context".into(), "parent-context-1".into())].into(),
    };
    query.variant_family = Some(culprit_model::workload::QueryVariantFamily {
        variant: query.identity.clone(),
        parent: parent.clone(),
        dispatcher: NativePlanIdentity {
            query: parent,
            plan_id: "native-dispatcher-9".into(),
            qualifiers: [("generation".into(), "2".into())].into(),
        },
    });
    assert!(query.is_valid());
    (source, records)
}

/// A synthetic source dictionary exercises the shared contract without copying any provider's native taxonomy.
pub fn wait_semantics(capture: WaitCaptureState) -> QueryWaitSemantics {
    QueryWaitSemantics {
        capture,
        coverage: WaitCaptureCoverage::Qualified,
        categories: [
            (
                "native-page-io".into(),
                NativeWaitMeaning {
                    native_name: "Native Page IO".into(),
                    disposition: WaitDisposition::Analyze(WaitClass::Io),
                },
            ),
            (
                "native-lock".into(),
                NativeWaitMeaning {
                    native_name: "Native Lock".into(),
                    disposition: WaitDisposition::Analyze(WaitClass::Lock),
                },
            ),
            (
                "native-idle".into(),
                NativeWaitMeaning { native_name: "Native Idle".into(), disposition: WaitDisposition::Ignore },
            ),
            (
                "native-unknown".into(),
                NativeWaitMeaning { native_name: "Native Unknown".into(), disposition: WaitDisposition::Unknown },
            ),
        ]
        .into(),
    }
}

pub fn query_wait_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    query_wait_evidence_cases_for(engine_ids::POSTGRES)
}

pub fn query_wait_evidence_cases_for(
    engine: culprit_model::EngineId,
) -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let mut cases = [
        (Some(WaitCaptureState::Enabled), Some("native-page-io")),
        (Some(WaitCaptureState::Enabled), None),
        (None, Some("native-page-io")),
        (Some(WaitCaptureState::Enabled), Some("future-native-id")),
        (Some(WaitCaptureState::Enabled), Some("native-unknown")),
        (Some(WaitCaptureState::Enabled), Some("native-idle")),
        (Some(WaitCaptureState::Disabled), Some("native-page-io")),
        (Some(WaitCaptureState::Unavailable), Some("native-page-io")),
    ]
    .into_iter()
    .map(|(capture, category)| {
        let (mut source, mut records) = query_evidence_for(engine.clone());
        let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
        history.waits = capture.map(wait_semantics);
        records.retain_mut(|record| match record {
            TelemetryRecord::QueryWaits(wait) => match category {
                Some(category) => {
                    wait.category = category.into();
                    true
                }
                None => false,
            },
            _ => true,
        });
        (source, records)
    })
    .collect::<Vec<_>>();
    let (mut source, records) = cases[0].clone();
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history.waits.as_mut().unwrap().coverage = WaitCaptureCoverage::Unverified;
    cases.push((source, records));
    cases.push(query_wait_fragments_for(engine));
    cases
}

/// Same-category fragments retain different outcomes and native routing dimensions; no last/stddev representative.
pub fn query_wait_fragment_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    query_wait_fragments_for(engine_ids::POSTGRES)
}

pub fn query_wait_fragments_for(engine: culprit_model::EngineId) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut records) = query_evidence_for(engine);
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!("native query history") };
    history.waits = Some(wait_semantics(WaitCaptureState::Enabled));
    let mut fragment = records
        .iter()
        .find_map(|record| match record {
            TelemetryRecord::QueryWaits(wait) => Some(wait.clone()),
            _ => None,
        })
        .unwrap();
    fragment.key.native.id = "native-waits-2".into();
    fragment.key.native.qualifiers.insert("execution_type".into(), "3".into());
    fragment.key.native.qualifiers.insert("native-replica".into(), "other-original-member".into());
    fragment.last = Some(MeasurementValue::count(7));
    fragment.standard_deviation = Some(1.25);
    fragment.outcome_description = Some("Aborted".into());
    records.push(TelemetryRecord::QueryWaits(fragment));
    (source, records)
}

/// Exact endpoint/unknown-mean corpus shared by canonical SDK, local and both warehouse readers.
pub fn query_runtime_fragment_evidence(missing_mean: bool) -> (CollectionDescription, Vec<TelemetryRecord>) {
    query_runtime_fragments_for(engine_ids::POSTGRES, missing_mean)
}

pub fn query_runtime_fragments_for(
    engine: culprit_model::EngineId,
    missing_mean: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (source, mut records) = query_evidence_for(engine);
    let first = records
        .iter()
        .find_map(|record| match record {
            TelemetryRecord::QueryRuntime(row) => Some(row.clone()),
            _ => None,
        })
        .unwrap();
    records.retain(|record| !matches!(record, TelemetryRecord::QueryRuntime(_)));
    for (index, outcome) in ["0", "3"].into_iter().enumerate() {
        let mut row = first.clone();
        row.key.native.id = format!("original-runtime-{index}");
        row.key.native.qualifiers.insert("execution_type".into(), outcome.into());
        row.executions = culprit_model::Counter::new(if index == 0 { 2 } else { 3 });
        row.metrics = vec![
            RuntimeMetric {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Microseconds,
                average: if missing_mean && index == 0 { None } else { Some(1000.0) },
                minimum: Some(MeasurementValue::count(1)),
                maximum: Some(MeasurementValue::count(i64::MAX as u64)),
                last: Some(MeasurementValue::count(9_007_199_254_740_993u64 + index as u64)),
                standard_deviation: Some(index as f64 + 0.75),
            },
            RuntimeMetric {
                key: RuntimeMetricKey::PhysicalReadOperations,
                unit: RuntimeMetricUnit::Count,
                average: Some(1.25),
                minimum: Some(MeasurementValue::count(0)),
                maximum: Some(MeasurementValue::count(9)),
                last: Some(MeasurementValue::count(7)),
                standard_deviation: None,
            },
            RuntimeMetric::average(
                RuntimeMetricKey::PhysicalReads,
                RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                9.5,
            ),
            RuntimeMetric::average(
                RuntimeMetricKey::TemporaryStorage,
                RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                2.5,
            ),
        ];
        records.push(TelemetryRecord::QueryRuntime(row));
    }
    (source, records)
}
