//! Join PostgreSQL's plans, pressure, settings and scheduled jobs to the snapshot of a finished scan.
use crate::{
    captures::{bind_replication_read, bind_timescale_job_read},
    interactive::bind_plan,
};
use culprit_core::{
    ConnectionOutcomeSnapshot, NativeTableFacts, Observation, ObservationBody, Snapshot, SnapshotAcquisition,
    SnapshotNative, TableNative, adapter_capture::split_workload, facts::EngineFact, source_id, waits::PressureNative,
};
use culprit_model::{
    MeasurementScope, SnapshotBase,
    coverage::sources,
    error::Result,
    posture::{POSTURE_SOURCE, PostureSnapshot},
    resources::FileScope,
    snapshot_options::{RecordedScanRequest, SnapshotOptions},
};
use culprit_postgres_knowledge::facts::{PostgresFact, rows::FactIn};
use culprit_postgres_knowledge::{
    ID,
    retention::RetentionCoverage,
    scan::{PostgresAcquisition, PostgresScan, PostgresScanParts, ScanOperations},
    timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE,
};

pub(crate) fn bind(read: PostgresScan, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
    options.require_default_workload_population()?;
    let PostgresScan { mut input, workload, pressure, unencrypted_sessions, jobs } = read;
    let jobs = if let Some(settled) = jobs {
        let (jobs, coverage) = settled.bind(bind_timescale_job_read);
        input = input.with_coverage(coverage)?;
        jobs
    } else {
        None
    };
    let PostgresScanParts { base, mut hypertables, settings, operations } = input.into_parts();
    let mut fields = base.into_fields();
    let mut native = SnapshotNative::empty(ID);
    (fields.workload, native.workload) = split_workload(workload, bind_plan, |measured, _| measured)?;
    fields.scan_request = RecordedScanRequest::from_options(Some(options)).scan_request;
    let mut retention = None;
    native.pressure = pressure
        .map(|reads| -> Result<_> {
            retention = reads.retention;
            Ok(PressureNative {
                replication: reads.replication.map(bind_replication_read).transpose()?.map(Box::new),
                connection_outcomes: reads.connection_outcomes.map(bind_database_outcomes).map(Box::new),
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
                    facts: NativeTableFacts::from(hypertable),
                },
            );
        }
    }
    if let Some(read) = retention {
        let fact = EngineFact::Postgres(PostgresFact::RetentionRead(Box::new(read)));
        native.observations.push(Observation::new(
            RetentionCoverage::SOURCE,
            MeasurementScope::Server,
            ObservationBody::Engine(fact),
        ));
    }
    if let Some(settings) = settings {
        native.observations.push(scan_fact(sources::SETTINGS, PostgresFact::SettingsRead(settings)));
    }
    let page_checksums = culprit_postgres_knowledge::settings::page_checksums(&fields.settings);
    let posture = PostureSnapshot { unencrypted_sessions, page_checksums, ..Default::default() };
    if posture.has_any_observation() {
        native.observations.push(Observation::database(POSTURE_SOURCE, ObservationBody::Posture(Box::new(posture))));
    }
    native.observations.push(Observation::database(
        sources::INDEXES,
        ObservationBody::IndexUsageScope(PostgresAcquisition::INDEX_USAGE_SCOPE),
    ));
    let ScanOperations { freeze_ages, counters, sequences, timescale_filtered } = operations;
    let freeze = freeze_ages.into_iter().map(|age| {
        scan_fact(culprit_postgres_knowledge::scan_sources::MULTIXACTS.name, PostgresFact::MultixactFreezeAge(age))
    });
    let observations =
        counters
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
            TIMESCALE_JOBS_SOURCE,
            PostgresFact::TimescaleJobs { snapshot: Box::new(jobs), read_complete: true },
        ));
    }
    Snapshot::from_parts(SnapshotBase::assemble(fields, Default::default())?, native).map(SnapshotAcquisition::from)
}

fn scan_fact(source: &str, value: FactIn<Observation>) -> Observation {
    Observation::database(source, ObservationBody::Engine(EngineFact::Postgres(value)))
}

fn bind_database_outcomes(
    read: culprit_postgres_knowledge::connection_outcomes::DatabaseOutcomes,
) -> ConnectionOutcomeSnapshot {
    ConnectionOutcomeSnapshot {
        target: read.target,
        context: read.context,
        sources: vec![read.source],
        observations: read.observation.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests;
