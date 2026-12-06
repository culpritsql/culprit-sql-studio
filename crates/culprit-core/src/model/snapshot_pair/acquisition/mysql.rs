//! Bind the MySQL owner's acquisition to the common host snapshot and tagged originals.
use culprit_model::SnapshotBase;
use culprit_mysql_knowledge::scan::{MysqlAcquisition, ScanOperations, ScanOriginals};
use culprit_protocol::SourceShutdown;

use super::{Acquisition, SnapshotAcquisition, require_source_ownership};
use crate::{
    ConnectionOutcomeObservation, ConnectionOutcomeSnapshot, Observation, ObservationBody, PostureSnapshot, Result,
    Snapshot, SnapshotNative, SnapshotOptions, WaitStat, Workload, engine_ids,
    facts::{EngineFact, MysqlFact},
    model::{
        scan_request::RecordedScanRequest,
        snapshot_pair::{split_waits, workload_rows},
    },
    operations::IndexUsageScope,
    source_id,
    telemetry::{
        CollectionStop, MYSQL_SCHEDULED_EVENTS_SOURCE, ReplicationSnapshot, StatementCounterSnapshot,
        bind_event_acquisition, mysql_channel_observation,
    },
    waits::PressureNative,
};

/// Shared values that still carry the host's built-in plan or counter types.
pub struct MysqlScanBindings {
    pub workload: Option<Workload>,
    pub waits: Vec<WaitStat>,
    pub statement_work: Box<StatementCounterSnapshot>,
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
        let MysqlScanBindings { workload, waits, statement_work, shutdown } = bindings;
        let mut native = SnapshotNative::empty(engine_ids::MYSQL);
        (fields.workload, native.workload) = workload_rows::split(workload)?;
        (fields.waits, native.wait_categories) = split_waits(waits);
        fields.scan_request = scan_request;
        let ScanOriginals {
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

        let statement_work =
            Observation::database(statement_work.source.clone(), ObservationBody::StatementWork(statement_work));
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

fn native_fact(fact: MysqlFact) -> ObservationBody {
    ObservationBody::Engine(EngineFact::Mysql(fact))
}

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}
