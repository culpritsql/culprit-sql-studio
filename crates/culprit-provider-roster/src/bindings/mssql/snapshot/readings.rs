//! Attach the families of a finished SQL Server scan to its snapshot, always in the same order.
use crate::mssql::{
    MssqlFact,
    captures::{
        bind_agent_inventory, bind_cleanup_horizon, bind_compilation_point, bind_compiler_gateway,
        bind_page_wait_snapshot, bind_persistent_versions, bind_resource_measurement, bind_task_space_snapshot,
    },
    telemetry::{CleanupSnapshot, CompilationSnapshot, CompilerAdmissionSnapshot},
};
use culprit_core::{IndexNative, Observation, ObservationBody, ResourceSample, SnapshotNative, TableNative};
use culprit_model::{
    Coverage, MeasurementScope, Result, SnapshotBaseFields, coverage::sources::INDEXES, posture::POSTURE_SOURCE,
};
use culprit_mssql::{
    agent_jobs::JOBS as MSSQL_AGENT_JOBS_SOURCE,
    catalog::{database_properties::DATABASE_PROPERTIES_SOURCE, projection::CatalogRows},
    cleanup::capture::CleanupSample,
    operations::storage::{FILE_CAPACITY, OperationalScan},
    read_sources::activity::STATEMENT_GRANTS,
    resources::{instance::INSTANCE_RESOURCES_SOURCE, log_rates::CONFIGURED_LOG_RATES_SOURCE},
    scan::MssqlScanOriginals,
    snapshot_facts::MssqlSnapshotFacts,
    sources::CURRENT_REQUEST_MEMORY,
    suspect_pages::SuspectPagesRead,
};

use culprit_protocol::saved_scan::ObservedFact;

use super::pressure::{bind_pressure, bind_request_memory, bind_statement_grants};

pub(super) fn attach(
    native: &mut SnapshotNative,
    base: &mut SnapshotBaseFields,
    originals: MssqlScanOriginals,
) -> Result<Coverage> {
    let index_usage_scope = originals.index_usage_scope();
    if let Some(read) = originals.indexed_views {
        record(native, INDEXES, MeasurementScope::Database, MssqlFact::IndexedViews(read));
    }
    native.observations.push(Observation::database(INDEXES, ObservationBody::IndexUsageScope(index_usage_scope)));
    let cleanup = originals.cleanup;
    for read in cleanup
        .persistent_versions
        .map(|sample| cleanup_snapshot(sample, bind_persistent_versions))
        .into_iter()
        .chain(cleanup.transactions.map(|sample| cleanup_snapshot(sample, bind_cleanup_horizon)))
    {
        record(native, read.source.clone(), MeasurementScope::Database, MssqlFact::Cleanup(Box::new(read)));
    }
    if let Some(samples) = originals.compiler_gateways {
        let read = CompilerAdmissionSnapshot {
            source: culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
            context: None,
            observations: samples.into_iter().map(bind_compiler_gateway).collect(),
        };
        record(
            native,
            culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id,
            MeasurementScope::Server,
            MssqlFact::CompilerAdmission(Box::new(read)),
        );
    }
    if let Some(read) = originals.database_properties {
        record(native, DATABASE_PROPERTIES_SOURCE, MeasurementScope::Database, MssqlFact::DatabasePropertiesRead(read));
    }
    if let Some(read) = originals.compilation {
        record(
            native,
            culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id,
            MeasurementScope::Database,
            MssqlFact::QueryCompilation(Box::new(CompilationSnapshot::from_read(read, bind_compilation_point))),
        );
    }
    if let Some(read) = originals.posture {
        native
            .observations
            .push(Observation::database(POSTURE_SOURCE, ObservationBody::Posture(Box::new(read.snapshot()))));
    }
    attach_catalog(native, base, originals.catalog);
    base.resources = native.record_resources(
        originals
            .resources
            .iter()
            .map(|sample| ResourceSample::from_measurement(bind_resource_measurement(sample.measurement_fields())))
            .collect(),
    );
    if let Some(mut readings) = originals.pressure {
        if let Some(read) = readings.instance_resources.take() {
            record(native, INSTANCE_RESOURCES_SOURCE, MeasurementScope::Server, MssqlFact::InstanceResourcesRead(read));
        }
        if let Some(read) = readings.configured_log_rates.take() {
            record(
                native,
                CONFIGURED_LOG_RATES_SOURCE,
                MeasurementScope::Database,
                MssqlFact::ConfiguredLogRatesRead(read),
            );
        }
        if let Some(read) = readings.request_memory.take() {
            record(
                native,
                CURRENT_REQUEST_MEMORY.name,
                MeasurementScope::Server,
                MssqlFact::RequestMemory(Box::new(bind_request_memory(read))),
            );
        }
        for read in std::mem::take(&mut readings.grants) {
            record(
                native,
                STATEMENT_GRANTS.id,
                MeasurementScope::Database,
                MssqlFact::StatementGrants(Box::new(bind_statement_grants(read))),
            );
        }
        let pressure = bind_pressure(readings);
        base.pressure = Some(pressure.base);
        native.pressure = Some(pressure.native);
    }
    let (coverage, suspect_pages) = attach_storage(native, originals.storage);
    native.facts = Some(
        MssqlSnapshotFacts {
            plan_cache: originals.plan_cache,
            tuning: originals.tuning,
            suspect_pages,
            // The baselines come from an earlier scan, when this one is compared with it.
            ..Default::default()
        }
        .into(),
    );
    for row in originals.checked {
        let ObservedFact { source, scope, fact } = row.observed()?;
        record(native, source, scope, fact);
    }
    if let Some(read) = originals.memory_failures {
        record(native, read.source.clone(), read.scope, MssqlFact::MemoryFailures(Box::new(read)));
    }
    if let Some(read) = originals.page_waits {
        let read = bind_page_wait_snapshot(read);
        record(
            native,
            culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id,
            MeasurementScope::Database,
            MssqlFact::PageWaits(Box::new(read)),
        );
    }
    if let Some(read) = originals.task_space {
        let read = bind_task_space_snapshot(read);
        record(
            native,
            culprit_mssql::read_sources::activity::TASK_SPACE.id,
            MeasurementScope::Server,
            MssqlFact::TaskSpaceRead(Box::new(read)),
        );
    }
    if let Some(read) = originals.jobs {
        let snapshot = bind_agent_inventory(read);
        record(
            native,
            MSSQL_AGENT_JOBS_SOURCE,
            MeasurementScope::Server,
            MssqlFact::AgentJobs { snapshot: Box::new(snapshot), read_complete: true },
        );
    }
    if let Some(read) = originals.extended_events {
        record(native, read.source.clone(), MeasurementScope::Server, MssqlFact::ExtendedEvents(Box::new(read)));
    }
    Ok(coverage)
}

fn record(native: &mut SnapshotNative, source: impl Into<String>, scope: MeasurementScope, fact: MssqlFact) {
    native.observations.push(Observation::new(source.into(), scope, ObservationBody::Engine(fact.into())));
}

fn cleanup_snapshot<T>(sample: CleanupSample<T>, bind: fn(T) -> Observation) -> CleanupSnapshot {
    let observation = bind(sample.value);
    CleanupSnapshot {
        source: observation.source.to_string(),
        observed_from: sample.observed_from,
        observed_until: sample.observed_until,
        observations: vec![observation],
    }
}

fn attach_catalog(native: &mut SnapshotNative, base: &mut SnapshotBaseFields, catalog: CatalogRows) {
    native.tables.clear();
    base.tables = catalog
        .tables
        .into_iter()
        .enumerate()
        .map(|(position, table)| {
            native.tables.insert(
                position,
                TableNative {
                    schema: table.row.schema.clone(),
                    name: table.row.name.clone(),
                    facts: table.native.into(),
                },
            );
            table.row
        })
        .collect();

    native.indexes.clear();
    base.indexes = catalog
        .indexes
        .into_iter()
        .enumerate()
        .map(|(position, index)| {
            if let Some(facts) = index.native {
                native.indexes.insert(
                    position,
                    IndexNative {
                        schema: index.row.schema.clone(),
                        table: index.row.table.clone(),
                        name: index.row.name.clone(),
                        facts: facts.into(),
                    },
                );
            }
            index.row
        })
        .collect();
    base.columns = catalog.columns;
    base.foreign_keys = catalog.foreign_keys;
    base.statistics = catalog.statistics;
    base.missing_indexes = catalog.missing_indexes;
    base.constraints = catalog.constraints;
}

fn attach_storage(native: &mut SnapshotNative, scan: OperationalScan) -> (Coverage, Option<SuspectPagesRead>) {
    let evidence = scan.into_evidence();
    if let Some(read) = &evidence.storage {
        native.observations.extend(read.projected_spaces().map(Observation::from_space));
    }
    native.observations.extend(evidence.sequences.into_iter().map(Observation::from_sequence));
    if let Some(read) = evidence.storage {
        native.observations.push(Observation::database(
            FILE_CAPACITY.name,
            ObservationBody::Engine(MssqlFact::Storage(Box::new(read)).into()),
        ));
    }
    (evidence.coverage, evidence.suspect_pages)
}

#[cfg(test)]
mod tests;
