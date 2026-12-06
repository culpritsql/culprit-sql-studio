//! Bind the MySQL owner's acquisition to the common host snapshot and tagged originals.
use culprit_model::SnapshotBase;
use culprit_mysql_knowledge::{
    scan::{MysqlAcquisition, ScanOperations, ScanOriginals, statement_outcomes::StatementOutcomeRead},
    workload::SUMMARY,
};
use culprit_protocol::SourceShutdown;

use super::{Acquisition, SnapshotAcquisition, require_source_ownership};
use crate::{
    ConnectionOutcomeObservation, ConnectionOutcomeSnapshot, MeasurementScope, Observation, ObservationBody,
    PostureSnapshot, ResetMarker, Result, Snapshot, SnapshotNative, SnapshotOptions, WaitStat, Workload, engine_ids,
    facts::{EngineFact, MysqlFact},
    model::{
        scan_request::RecordedScanRequest,
        snapshot_pair::{split_waits, workload_rows},
    },
    operations::IndexUsageScope,
    source_id,
    telemetry::{
        CollectionStop, MYSQL_SCHEDULED_EVENTS_SOURCE, MeasurementValue, ReplicationSnapshot, RuntimeMetricKey,
        RuntimeMetricUnit, StatementCounter, StatementCounterSample, StatementCounterSnapshot, bind_event_acquisition,
        mysql_channel_observation,
    },
    waits::PressureNative,
};

/// Shared values that still carry the host's built-in plan or counter types.
pub struct MysqlScanBindings {
    pub workload: Option<Workload>,
    pub waits: Vec<WaitStat>,
    pub shutdown: SourceShutdown,
}

impl SnapshotAcquisition {
    pub fn from_mysql(input: MysqlAcquisition, bindings: MysqlScanBindings, options: &SnapshotOptions) -> Result<Self> {
        options.require_default_workload_population()?;
        let scan_request = RecordedScanRequest::from_options(Some(options)).scan_request;
        Ok(Self(Acquisition::Mysql(Box::new(MysqlPending { input, bindings, scan_request }))))
    }
}

pub(super) struct MysqlPending {
    input: MysqlAcquisition,
    bindings: MysqlScanBindings,
    scan_request: Option<culprit_model::resources::ScanRequestSummary>,
}

impl MysqlPending {
    pub(super) fn base(&self) -> &SnapshotBase {
        self.input.base()
    }

    pub(super) fn compose(self) -> Result<Snapshot> {
        let Self { input, bindings, scan_request } = self;
        let (base, originals) = input.into_parts();
        let mut fields = base.into_fields();
        let MysqlScanBindings { workload, waits, shutdown } = bindings;
        let mut native = SnapshotNative::empty(engine_ids::MYSQL);
        (fields.workload, native.workload) = workload_rows::split(workload)?;
        (fields.waits, native.wait_categories) = split_waits(waits);
        fields.scan_request = scan_request;
        let ScanOriginals {
            statement_work,
            operations,
            channels,
            connections,
            unencrypted_sessions,
            events,
            error_log,
            session_memory,
        } = originals;
        let replication = channels
            .map(|read| {
                let observations = read.channels.into_iter().map(mysql_channel_observation).collect::<Result<_>>()?;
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

        let statement_work = Observation::database(
            SUMMARY,
            ObservationBody::StatementWork(Box::new(bind_statement_work(statement_work)?)),
        );
        let (early_work, fenced_work) = match shutdown {
            SourceShutdown::Quiescent => (Some(statement_work), None),
            SourceShutdown::Unconfirmed => (None, Some(statement_work)),
        };
        native.observations.extend(early_work);
        native.observations.push(Observation::database(
            source_id::INDEXES,
            ObservationBody::IndexUsageScope(IndexUsageScope::ConnectedMember),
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
            native
                .observations
                .push(Observation::server(source_id::CLUSTER_HEALTH, native_fact(MysqlFact::ClusterHealth(cluster))));
        }
        if let Some(count) = unencrypted_sessions {
            native.observations.push(Observation::database(
                crate::POSTURE_SOURCE,
                ObservationBody::Posture(Box::new(PostureSnapshot {
                    unencrypted_sessions: Some(count),
                    ..Default::default()
                })),
            ));
        }
        native.observations.extend(fenced_work);
        if let Some(log) = error_log {
            native
                .observations
                .push(Observation::server(log.source.clone(), native_fact(MysqlFact::ErrorLog(Box::new(log)))));
        }
        if let Some(events) = events {
            let events = bind_event_acquisition(events);
            native.observations.push(Observation::database(
                MYSQL_SCHEDULED_EVENTS_SOURCE,
                native_fact(MysqlFact::ScheduledEvents { snapshot: Box::new(events), read_complete: true }),
            ));
        }
        if let Some(memory) = session_memory {
            native.observations.push(Observation::server(
                source_id::SESSION_MEMORY,
                native_fact(MysqlFact::SessionMemorySnapshot(Box::new(memory))),
            ));
        }
        require_source_ownership(&native)?;
        let base = SnapshotBase::assemble(fields, Default::default())?;
        Snapshot::from_parts(base, native)
    }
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
            Some(StatementCounter {
                key,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::Integer(value?.into()),
            })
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

fn native_fact(fact: MysqlFact) -> ObservationBody {
    ObservationBody::Engine(EngineFact::Mysql(fact))
}

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::bind_statement_work;
    use crate::{ObservationBody, ResetMarker, engine_ids};
    use culprit_model::{Counter, DatabaseIdentity, NativeQueryIdentity};
    use culprit_mysql_knowledge::scan::statement_outcomes::{DigestPoint, StatementOutcomeRead};

    #[test]
    fn host_binding_preserves_the_native_clock_exact_outcomes_and_partial_roster() {
        let database = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "example.invalid", 3306, None);
        let point = DigestPoint {
            identity: NativeQueryIdentity {
                query_id: "0123456789abcdef0123456789abcdef".into(),
                qualifiers: [("schema".into(), "shop".into())].into(),
            },
            observed_at: "2026-03-04T12:00:00.123456Z".into(),
            executions: Counter::new(1),
            errors: Some(Counter::new(9_007_199_254_740_993)),
            warnings: None,
        };
        let expected_key = point.identity.statement_counter_key().unwrap();
        let read = StatementOutcomeRead::new(database, vec![point]).unwrap();
        let bound = bind_statement_work(read).unwrap();
        assert_eq!(bound.coverage.state, crate::SourceState::Partial);
        assert!(!bound.coverage.complete_scope);
        let context = bound.context.as_ref().unwrap();
        assert_eq!(context.observed_from, "2026-03-04T12:00:00.123456Z");
        assert_eq!(context.observed_until, context.observed_from);
        assert_eq!(context.partition, culprit_protocol::SourcePartition::Target);
        assert_eq!(bound.observations[0].key, expected_key);
        let ObservationBody::StatementCounters(point) = &bound.observations[0].body else { panic!("native outcome") };
        assert_eq!(point.reset, ResetMarker::Unknown);
        let counts = point.outcomes().unwrap();
        assert_eq!(counts.errors.as_deref(), Some("9007199254740993"));
        assert_eq!(counts.warnings, None);
    }
}
