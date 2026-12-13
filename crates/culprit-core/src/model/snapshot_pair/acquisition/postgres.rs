//! Bind PostgreSQL scan originals to the shared catalog and plan slots.
use culprit_model::SnapshotBase;
use culprit_postgres_knowledge::scan::{PostgresAcquisition, PostgresScanParts, PostgresWorkload, ScanOperations};

use super::{Acquisition, SnapshotAcquisition, require_source_ownership};
use crate::model::{scan_request::RecordedScanRequest, snapshot_pair::workload_rows};
use crate::{
    Observation, ObservationBody, Snapshot, SnapshotNative, TableNative,
    facts::{EngineFact, PostgresFact},
    operations::IndexUsageScope,
    source_id,
    telemetry::TimescaleJobsSnapshot,
    waits::PressureNative,
};
use culprit_model::{
    MeasurementScope, error::Result, posture::PostureSnapshot, resources::FileScope, snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::engine_ids;

/// The plan, generic counter and retained-receipt values composed by Core.
struct PostgresScanBindings {
    workload: Option<PostgresWorkload>,
    pressure: Option<culprit_postgres_knowledge::scan::pressure::PressureReads>,
    unencrypted_sessions: Option<u64>,
    jobs: Option<TimescaleJobsSnapshot>,
}

impl SnapshotAcquisition {
    pub fn from_postgres(
        read: culprit_postgres_knowledge::scan::PostgresScan,
        options: &SnapshotOptions,
    ) -> Result<Self> {
        options.require_default_workload_population()?;
        let culprit_postgres_knowledge::scan::PostgresScan {
            mut input,
            workload,
            pressure,
            unencrypted_sessions,
            jobs,
        } = read;
        let jobs = if let Some(settled) = jobs {
            let (jobs, coverage) = settled.bind(crate::facts::postgres::bind_timescale_job_read);
            input = input.with_coverage(coverage)?;
            jobs
        } else {
            None
        };
        let bindings = PostgresScanBindings { workload, pressure, unencrypted_sessions, jobs };
        let scan_request = RecordedScanRequest::from_options(Some(options)).scan_request;
        Ok(Self(Acquisition::Postgres(Box::new(PostgresPending { input, bindings, scan_request }))))
    }
}

pub(super) struct PostgresPending {
    input: PostgresAcquisition<culprit_postgres_knowledge::family::settings::SettingRow>,
    bindings: PostgresScanBindings,
    scan_request: Option<culprit_model::resources::ScanRequestSummary>,
}

impl PostgresPending {
    pub(super) fn base(&self) -> &SnapshotBase {
        self.input.base()
    }

    pub(super) fn compose(self) -> Result<Snapshot> {
        let Self { input, bindings, scan_request } = self;
        let PostgresScanParts { base, mut hypertables, settings, operations } = input.into_parts();
        let mut fields = base.into_fields();
        let PostgresScanBindings { workload, pressure, unencrypted_sessions, jobs } = bindings;
        let mut native = SnapshotNative::empty(engine_ids::POSTGRES);
        fields.workload = workload
            .map(|workload| {
                workload.try_map_queries(|position, query| {
                    query.try_map_evidence(|id, plan_id, row| {
                        let bound = workload_rows::split_plans(
                            row.plan,
                            row.plan_history,
                            crate::facts::postgres::bind_plan,
                            position,
                            id,
                            plan_id,
                        )?;
                        if let Some(attachments) = bound.attachments.into_evidence() {
                            native.workload.queries.insert(position, attachments);
                        }
                        Ok(culprit_model::workload::QueryEvidence {
                            plan: bound.direct,
                            plan_history: bound.history,
                            costs: row.costs,
                            plans: row.plans,
                            waits: row.waits,
                            temporary_work: row.temporary_work,
                        })
                    })
                })
            })
            .transpose()?;
        fields.scan_request = scan_request;
        native.pressure = pressure
            .map(|reads| -> Result<_> {
                Ok(PressureNative {
                    replication: reads
                        .replication
                        .map(crate::facts::postgres::bind_replication_read)
                        .transpose()?
                        .map(Box::new),
                    connection_outcomes: reads
                        .connection_outcomes
                        .map(crate::facts::postgres::bind_database_outcomes)
                        .map(Box::new),
                    retention: reads.retention,
                    resource_counters: reads.resource_counters,
                    ..Default::default()
                })
            })
            .transpose()?;
        for (position, table) in fields.tables.iter().enumerate() {
            if let Some(hypertable) = hypertables.remove(&(table.schema.clone(), table.name.clone())) {
                native.tables.insert(
                    position,
                    TableNative {
                        schema: table.schema.clone(),
                        name: table.name.clone(),
                        hypertable: Some(hypertable),
                        mssql: None,
                        docdb: None,
                    },
                );
            }
        }
        if let Some(settings) = settings {
            native.observations.push(scan_fact(
                culprit_model::coverage::sources::SETTINGS,
                PostgresFact::SettingsRead(Box::new(crate::facts::postgres::bind_settings_read(*settings)?)),
            ));
        }
        if let Some(count) = unencrypted_sessions {
            let posture = Box::new(PostureSnapshot { unencrypted_sessions: Some(count), ..Default::default() });
            native
                .observations
                .push(Observation::database(culprit_model::posture::POSTURE_SOURCE, ObservationBody::Posture(posture)));
        }
        native.observations.push(Observation::database(
            culprit_model::coverage::sources::INDEXES,
            ObservationBody::IndexUsageScope(IndexUsageScope::ConnectedMember),
        ));
        let ScanOperations { freeze_ages, counters, sequences, timescale_filtered } = operations;
        let freeze =
            freeze_ages.into_iter().map(|age| scan_fact(source_id::MULTIXACTS, PostgresFact::MultixactFreezeAge(age)));
        let observations = counters
            .into_iter()
            .map(|counter| {
                let scope = match counter.scope {
                    FileScope::Database => MeasurementScope::Database,
                    FileScope::Server => MeasurementScope::Server,
                };
                Observation::new(source_id::SIGNALS, scope, ObservationBody::Counter(counter))
            })
            .chain(sequences.into_iter().map(|sequence| {
                Observation::database(source_id::SEQUENCE_CAPACITY, ObservationBody::Sequence(sequence))
            }));
        if timescale_filtered {
            native.observations.extend(observations.chain(freeze));
        } else {
            native.observations.extend(freeze.chain(observations));
        }
        if let Some(jobs) = jobs {
            native.observations.push(scan_fact(
                culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE,
                PostgresFact::TimescaleJobs { snapshot: Box::new(jobs), read_complete: true },
            ));
        }
        require_source_ownership(&native)?;
        let base = SnapshotBase::assemble(fields, Default::default())?;
        Snapshot::from_parts(base, native)
    }
}

fn scan_fact(source: &str, value: PostgresFact) -> Observation {
    Observation::database(source, ObservationBody::Engine(EngineFact::Postgres(value)))
}
