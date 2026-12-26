//! Join MySQL's native facts, its statement work and its replication to the snapshot of a finished scan.
use culprit_model::SnapshotBase;
use culprit_mysql_knowledge::{
    facts::{MysqlFact, rows::FactIn},
    scan::{MysqlAcquisition, ScanOperations, ScanOriginals, statement_outcomes::StatementOutcomeRead},
    workload::SUMMARY,
};
use culprit_protocol::SourceShutdown;

use culprit_core::{
    ConnectionOutcomeSnapshot, Observation, ObservationBody, Snapshot, SnapshotAcquisition, SnapshotNative,
    facts::EngineFact,
    source_id,
    telemetry::{ReplicationSnapshot, StatementCounterSnapshot},
    waits::PressureNative,
};
use culprit_model::{
    MeasurementScope,
    error::Result,
    error_detail::CollectionStop,
    posture::PostureSnapshot,
    resources::ConnectionOutcomeObservation,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    time::ResetMarker,
};
use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{StatementCounter, StatementCounterSample};

use crate::scheduled_events::bind_event_acquisition;

pub(crate) fn bind(input: MysqlAcquisition) -> Result<SnapshotAcquisition> {
    let (base, originals, shutdown) = input.into_parts();
    let fields = base.into_fields();
    let mut native = SnapshotNative::empty(engine_ids::MYSQL);
    let ScanOriginals {
        wait_categories,
        statement_work,
        operations,
        channels,
        connections,
        unencrypted_sessions,
        events,
        error_log,
        session_memory,
    } = originals;
    native.wait_categories = wait_categories;
    let replication = channels
        .map(|read| {
            let observations =
                read.channels.into_iter().map(crate::captures::channel_observation).collect::<Result<_>>()?;
            let snapshot =
                ReplicationSnapshot { context: read.context.into(), sources: vec![read.source], observations };
            snapshot.is_valid().then(|| Box::new(snapshot)).ok_or_else(invalid)
        })
        .transpose()?;
    let connection_outcomes = connections
        .map(|read| {
            let source = read.source.source.clone();
            let observations = read
                .counters
                .into_iter()
                .map(|counters| ConnectionOutcomeObservation { source: source.to_string(), counters })
                .collect();
            let snapshot = ConnectionOutcomeSnapshot {
                target: read.target,
                context: read.context,
                sources: vec![read.source],
                observations,
            };
            snapshot.is_valid().then(|| Box::new(snapshot)).ok_or_else(invalid)
        })
        .transpose()?;
    native.pressure =
        fields.pressure.as_ref().map(|_| PressureNative { replication, connection_outcomes, ..Default::default() });

    let statement_work =
        Observation::database(SUMMARY, ObservationBody::StatementWork(Box::new(bind_statement_work(statement_work)?)));
    let (early_work, fenced_work) = match shutdown {
        SourceShutdown::Quiescent => (Some(statement_work), None),
        SourceShutdown::Unconfirmed => (None, Some(statement_work)),
    };
    native.observations.extend(early_work);
    native.observations.push(Observation::database(
        culprit_model::coverage::sources::INDEXES,
        ObservationBody::IndexUsageScope(MysqlAcquisition::INDEX_USAGE_SCOPE),
    ));
    let ScanOperations { redo_waits, allocators, cluster } = operations;
    if let Some(counter) = redo_waits {
        native.observations.push(Observation::server(source_id::SIGNALS, ObservationBody::Counter(counter)));
    }
    native.observations.extend(
        allocators
            .into_iter()
            .map(|value| Observation::database(source_id::SEQUENCE_CAPACITY, ObservationBody::Sequence(value))),
    );
    if let Some(cluster) = cluster {
        native.observations.push(Observation::server(
            culprit_mysql_knowledge::reads::sources::CLUSTER_HEALTH.name,
            native_fact(MysqlFact::ClusterHealth(cluster)),
        ));
    }
    let page_checksums = culprit_mysql_knowledge::settings::page_checksums(&fields.settings);
    let posture = PostureSnapshot { unencrypted_sessions, page_checksums, ..Default::default() };
    if posture.has_any_observation() {
        let body = ObservationBody::Posture(Box::new(posture));
        native.observations.push(Observation::database(culprit_model::posture::POSTURE_SOURCE, body));
    }
    native.observations.extend(fenced_work);
    if let Some(log) = error_log {
        native
            .observations
            .push(Observation::server(log.source.clone(), native_fact(MysqlFact::ErrorLog(Box::new(log)))));
    }
    if let Some(events) = events {
        let events = bind_event_acquisition(events)?;
        native.observations.push(Observation::database(
            MYSQL_SCHEDULED_EVENTS_SOURCE,
            native_fact(MysqlFact::ScheduledEvents { snapshot: Box::new(events), read_complete: true }),
        ));
    }
    if let Some(memory) = session_memory {
        native.observations.push(Observation::server(
            culprit_mysql_knowledge::reads::sources::SESSION_MEMORY.name,
            native_fact(MysqlFact::SessionMemorySnapshot(Box::new(memory))),
        ));
    }
    let base = SnapshotBase::assemble(fields, Default::default())?;
    Snapshot::from_parts(base, native).map(SnapshotAcquisition::from)
}

fn bind_statement_work(read: StatementOutcomeRead) -> Result<StatementCounterSnapshot> {
    let (context, coverage, points) = read.into_parts();
    let mut observations = Vec::with_capacity(points.len());
    for point in points {
        let totals = [
            (RuntimeMetricKey::Errors, point.errors),
            (RuntimeMetricKey::Warnings, point.warnings),
            (RuntimeMetricKey::Executions, Some(point.executions)),
        ]
        .into_iter()
        .filter_map(|(key, value)| {
            Some(StatementCounter { key, unit: RuntimeMetricUnit::Count, total: MeasurementValue::Integer(value?) })
        })
        .collect();
        let sample = StatementCounterSample {
            member: None,
            scope: MeasurementScope::Database,
            identity: point.identity,
            observed_at: point.observed_at,
            reset: ResetMarker::Unknown,
            totals,
            distributions: vec![],
        };
        observations.push(Observation::sample(
            SUMMARY,
            sample.key()?,
            ObservationBody::StatementCounters(Box::new(sample)),
        ));
    }
    let snapshot = StatementCounterSnapshot { source: SUMMARY.into(), context, coverage, observations };
    snapshot.is_valid().then_some(snapshot).ok_or_else(invalid)
}

fn native_fact(fact: FactIn<Observation>) -> ObservationBody {
    ObservationBody::Engine(EngineFact::Mysql(fact))
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::bind_statement_work;
    use culprit_core::ObservationBody;
    use culprit_model::time::ResetMarker;
    use culprit_model::{Counter, DatabaseIdentity, NativeQueryIdentity};
    use culprit_mysql_knowledge::scan::statement_outcomes::{DigestPoint, StatementOutcomeRead};
    use culprit_portable_roster::engine_ids;

    #[test]
    fn host_binding_preserves_the_native_clock_exact_outcomes_and_partial_roster() {
        let database = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "example.invalid", 3306, None);
        let point = DigestPoint {
            identity: NativeQueryIdentity {
                query_id: "0123456789abcdef0123456789abcdef".into(),
                qualifiers: [("schema".into(), "shop".into())].into(),
            },
            observed_at: culprit_model::UtcInstant::parse("2026-03-04T12:00:00.123456Z").unwrap(),
            executions: Counter::new(1),
            errors: Some(Counter::new(9_007_199_254_740_993)),
            warnings: None,
        };
        let expected_key = point.identity.statement_counter_key().unwrap();
        let read = StatementOutcomeRead::new(database, vec![point]).unwrap();
        let bound = bind_statement_work(read).unwrap();
        assert_eq!(bound.coverage.state, culprit_model::coverage::SourceState::Partial);
        assert!(!bound.coverage.complete_scope);
        let context = bound.context.as_ref().unwrap();
        assert_eq!(context.observed_from, "2026-03-04T12:00:00.123456Z");
        assert_eq!(context.observed_until, context.observed_from);
        assert_eq!(context.partition, culprit_protocol::SourcePartition::Target);
        assert_eq!(bound.observations[0].key, expected_key);
        let ObservationBody::StatementCounters(point) = &bound.observations[0].body else { panic!("native outcome") };
        assert_eq!(point.reset, ResetMarker::Unknown);
        let counts = point.outcomes(None::<()>).unwrap();
        assert_eq!(counts.errors, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
        assert_eq!(counts.warnings, None);
    }
}
