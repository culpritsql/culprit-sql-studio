//! Sealed interval and population controls for collector readback.

use crate::capture_fixtures::{Recovery, fixture, queries, query_compilation_evidence};
use culprit_core::telemetry::*;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable},
    resources::{ResourceLimitBasis, ResourceStatistic, ResourceUnit},
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey,
        RuntimeMetricUnit, StatementReferences, WaitMeasurement,
    },
    workload::StatementOrigin,
};
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, QueryDefinition};
use culprit_protocol::{CollectionTarget, SampleHistoryHeader, StatementCounter, StatementCounterSample};

/// A real export/recovery fixture for each shared scope; no database identity is invented for it.
pub(crate) fn shared_resource(kind: SharedResourceKind, namespace: &str) -> (CollectionDescription, TelemetryRecord) {
    let (mut manifest, mut row) = fixture();
    manifest.source.target = CollectionTarget::Shared(SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::POSTGRES,
        kind,
        namespace: NativeIdentity::new(namespace),
        native: NativeIdentity::new("resource"),
    });
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) =
        &mut row.record
    else {
        unreachable!()
    };
    sample.metrics[0].scope = manifest.source.target.measurement_scope();
    sample.metrics[0].limit_basis = ResourceLimitBasis::Absolute;
    (manifest.source, row.record)
}

/// Pool history supplies no replica or promised period; host context is broader than the measured pool.
pub(crate) fn pool_history() -> (CollectionDescription, TelemetryRecord) {
    let (mut source, mut record) = shared_resource(SharedResourceKind::Pool, "fixture-server");
    let CollectionTarget::Shared(resource) = &mut source.target else { unreachable!() };
    resource.engine = culprit_portable_roster::engine_ids::MSSQL;
    source.source = culprit_mssql::read_sources::resources::POOL_RESOURCES.id.into();
    let SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(history), .. } =
        &mut source.observation
    else {
        unreachable!()
    };
    history.nominal_period_ms = None;
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) = &mut record
    else {
        unreachable!()
    };
    sample.replica_id = None;
    let cpu = &mut sample.metrics[0];
    cpu.period_ms = None;
    cpu.limit_basis = ResourceLimitBasis::PoolLimit;
    cpu.value = Some(0.0);
    let mut io = cpu.clone();
    io.key = "data_io".into();
    io.value = None;
    let mut storage = cpu.clone();
    storage.key = "used_storage".into();
    storage.statistic = ResourceStatistic::Point;
    storage.unit = ResourceUnit::Bytes;
    storage.limit_basis = ResourceLimitBasis::Absolute;
    storage.value = Some(512.0 * 1024.0 * 1024.0);
    let mut host = cpu.clone();
    host.key = "instance_memory".into();
    host.scope = culprit_model::MeasurementScope::Server;
    host.limit_basis = ResourceLimitBasis::InstanceLimit;
    host.value = Some(65.0);
    sample.metrics.extend([io, storage, host]);
    (source, record)
}

pub(crate) fn interval_queries(destination: &str, schema: &str) -> Recovery {
    let source = queries::source();
    let identity =
        NativeQueryIdentity { query_id: "opaque-query".into(), qualifiers: [("userid".into(), "17".into())].into() };
    let references = StatementReferences {
        query: Some(NativeDefinitionReference {
            native: identity.native(),
            definition_id: Some(identity.definition_id(&source).unwrap()),
        }),
        plan: None,
    };
    let runtime = TelemetryRecord::QueryRuntime(RuntimeMeasurement {
        key: NativeMeasurementKey {
            cohort: None,
            native: NativeIdentity::new("runtime-1"),
            references: references.clone(),
        },
        executions: culprit_model::Counter::new(9_007_199_254_740_993),
        metrics: vec![
            RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, 1.25),
            RuntimeMetric::average(
                RuntimeMetricKey::LogicalReads,
                RuntimeMetricUnit::Pages { bytes_per_page: 16384 },
                7.0,
            ),
        ],
        page_server_reads: None,
        is_forced: None,
        first_execution_at: None,
        last_execution_at: None,
    });
    let waits = TelemetryRecord::QueryWaits(WaitMeasurement {
        key: NativeMeasurementKey { cohort: None, native: NativeIdentity::new("wait-1"), references },
        category: "native-io".into(),
        unit: RuntimeMetricUnit::Microseconds,
        total: Some(MeasurementValue::Real(1.25)),
        average: None,
        minimum: None,
        maximum: None,
        last: None,
        standard_deviation: None,
        category_description: None,
        outcome_description: None,
    });
    let query = TelemetryRecord::QueryDefinition(QueryDefinition {
        variant_family: None,
        id: identity.definition_id(&source).unwrap(),
        identity,
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        context: Default::default(),
        context_available: false,
        source_text_bytes: None,
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
    });
    Recovery::capture(destination, schema, source, vec![runtime, waits, query], 9)
}

pub(crate) fn cumulative_queries(destination: &str, schema: &str) -> Recovery {
    let (mut manifest, _) = fixture();
    let CollectionTarget::Database(database) = &mut manifest.source.target else { panic!("database fixture") };
    database.engine = culprit_portable_roster::engine_ids::POSTGRES;
    manifest.source.source = "statement-counters-fixture".into();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::StatementCounters,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: 1,
        sources: vec![StateSourceCoverage::collected("native-query-counters".into(), 1)],
    });
    let sample = StatementCounterSample {
        member: None,
        scope: culprit_model::MeasurementScope::Database,
        distributions: vec![],
        identity: NativeQueryIdentity {
            query_id: "fingerprint".into(),
            qualifiers: [("userid".into(), "17".into()), ("dbid".into(), "42".into())].into(),
        },
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00Z").unwrap(),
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
        ],
    };
    let row = TelemetryRecord::Operational(culprit_core::Observation::sample(
        "native-query-counters",
        sample.key().unwrap(),
        culprit_core::ObservationBody::StatementCounters(Box::new(sample)),
    ));
    Recovery::capture(destination, schema, manifest.source, vec![row], 10)
}

pub(crate) fn query_compilation(destination: &str, schema: &str) -> Recovery {
    let (source, records) = query_compilation_evidence();
    Recovery::capture(destination, schema, source, records, 20_000)
}
