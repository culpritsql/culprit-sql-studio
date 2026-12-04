//! PostgreSQL maintenance-progress and index-wait phase interpretation.

use crate::views::maintenance_progress::{build_entry, phase_metrics};
use culprit_core::{
    MaintenanceProgressEntry, Observation, ObservationBody,
    facts::{EngineFact, PostgresFact},
    telemetry::*,
};
use culprit_model::{Metric, Result, key, t};

fn pg_row(row: &Observation) -> Option<&PostgresMaintenanceProgressObservation> {
    match &row.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(obs))) => Some(obs.as_ref()),
        _ => None,
    }
}

pub(crate) fn snapshot_limitations(observations: &[Observation], limitations: &mut Vec<String>) {
    if observations.iter().filter_map(pg_row).any(|row| {
        matches!(
            &row.work,
            PostgresMaintenanceWork::IndexBuild { progress }
                if progress.current_locker_pid.as_deref().is_some_and(|pid| pid != "0")
        )
    }) {
        limitations.push(t!("view.maintenance_progress.limit.locker"));
    }
    if observations.iter().filter_map(pg_row).any(|row| match &row.work {
        PostgresMaintenanceWork::Vacuum { progress } => progress.cost_delay_ms.is_some(),
        PostgresMaintenanceWork::Analyze { progress } => progress.cost_delay_ms.is_some(),
        _ => false,
    }) {
        limitations.push(t!("view.maintenance_progress.limit.cost_delay"));
    }
}

pub(crate) fn fits_source_scope(body: &ObservationBody, source: &CollectionDescription) -> Option<bool> {
    match body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(row))) => {
            Some(row.fits_source_scope(source))
        }
        _ => None,
    }
}

pub(crate) fn try_entry(body: &ObservationBody) -> Option<Result<MaintenanceProgressEntry>> {
    match body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(row))) => {
            Some(entry_from_postgres(row))
        }
        _ => None,
    }
}

pub(crate) fn blocking_entry(source: &CollectionDescription) -> Result<Option<MaintenanceProgressEntry>> {
    culprit_core::facts::postgres::blocking_maintenance_progress(&source.observation)
        .map(entry_from_postgres)
        .transpose()
}

fn entry_from_postgres(row: &PostgresMaintenanceProgressObservation) -> Result<MaintenanceProgressEntry> {
    let observation_key = row.key()?;
    let (native_explanation, metrics) = explain_work(&row.work);
    let wait = row.postgres_index_wait();
    let wait_texts = wait.as_ref().map(|w| explain_wait(w.phase));
    Ok(build_entry(
        observation_key,
        row.actor.clone(),
        row.database_oid.clone(),
        row.relation_reference(),
        row.index_reference(),
        row.command,
        row.phase.clone(),
        wait,
        wait_texts,
        native_explanation,
        metrics,
    ))
}

fn explain_wait(phase: PostgresIndexWaitPhase) -> (String, String, String) {
    let (explanation, investigation) = match phase {
        PostgresIndexWaitPhase::WritersBeforeBuild => (
            t!("view.maintenance_progress.wait.writers_before_build"),
            t!("view.maintenance_progress.wait.investigate_writers"),
        ),
        PostgresIndexWaitPhase::WritersBeforeValidation => (
            t!("view.maintenance_progress.wait.writers_before_validation"),
            t!("view.maintenance_progress.wait.investigate_writers"),
        ),
        PostgresIndexWaitPhase::OldSnapshots => (
            t!("view.maintenance_progress.wait.old_snapshots"),
            t!("view.maintenance_progress.wait.investigate_snapshots"),
        ),
        PostgresIndexWaitPhase::ReadersBeforeMarkingDead => (
            t!("view.maintenance_progress.wait.readers_before_marking_dead"),
            t!("view.maintenance_progress.wait.investigate_readers"),
        ),
        PostgresIndexWaitPhase::ReadersBeforeDropping => (
            t!("view.maintenance_progress.wait.readers_before_dropping"),
            t!("view.maintenance_progress.wait.investigate_readers"),
        ),
    };
    (explanation, investigation, t!("view.maintenance_progress.wait.verify"))
}

fn explain_work(work: &PostgresMaintenanceWork) -> (String, Vec<Metric>) {
    match work {
        PostgresMaintenanceWork::IndexBuild { progress: p } => (
            t!("view.maintenance_progress.entry.postgres"),
            phase_metrics([
                (key!("view.maintenance_progress.metric.blocks_done"), &p.blocks_done),
                (key!("view.maintenance_progress.metric.blocks_total"), &p.blocks_total),
                (key!("view.maintenance_progress.metric.tuples_done"), &p.tuples_done),
                (key!("view.maintenance_progress.metric.tuples_total"), &p.tuples_total),
                (key!("view.maintenance_progress.metric.lockers_done"), &p.lockers_done),
                (key!("view.maintenance_progress.metric.lockers_total"), &p.lockers_total),
                (key!("view.maintenance_progress.metric.locker_pid"), &p.current_locker_pid),
            ]),
        ),
        PostgresMaintenanceWork::Vacuum { progress: p } => (
            t!("view.maintenance_progress.entry.vacuum"),
            phase_metrics([
                (key!("view.maintenance_progress.metric.heap_blocks_total"), &p.heap_blks_total),
                (key!("view.maintenance_progress.metric.heap_blocks_scanned"), &p.heap_blks_scanned),
                (key!("view.maintenance_progress.metric.heap_blocks_vacuumed"), &p.heap_blks_vacuumed),
                (key!("view.maintenance_progress.metric.index_vacuum_cycles"), &p.index_vacuum_count),
                (key!("view.maintenance_progress.metric.legacy_dead_tuple_capacity"), &p.max_dead_tuples),
                (key!("view.maintenance_progress.metric.legacy_dead_tuples"), &p.num_dead_tuples),
                (key!("view.maintenance_progress.metric.vacuum_indexes_total"), &p.indexes_total),
                (key!("view.maintenance_progress.metric.vacuum_indexes_processed"), &p.indexes_processed),
                (key!("view.maintenance_progress.metric.dead_item_capacity_bytes"), &p.max_dead_tuple_bytes),
                (key!("view.maintenance_progress.metric.dead_item_bytes"), &p.dead_tuple_bytes),
                (key!("view.maintenance_progress.metric.dead_item_ids"), &p.num_dead_item_ids),
                (key!("view.maintenance_progress.metric.cost_delay_ms"), &p.cost_delay_ms),
            ]),
        ),
        PostgresMaintenanceWork::Analyze { progress: p } => (
            t!("view.maintenance_progress.entry.analyze"),
            phase_metrics([
                (key!("view.maintenance_progress.metric.sample_blocks_total"), &p.sample_blks_total),
                (key!("view.maintenance_progress.metric.sample_blocks_scanned"), &p.sample_blks_scanned),
                (key!("view.maintenance_progress.metric.extended_statistics_total"), &p.ext_stats_total),
                (key!("view.maintenance_progress.metric.extended_statistics_computed"), &p.ext_stats_computed),
                (key!("view.maintenance_progress.metric.child_tables_total"), &p.child_tables_total),
                (key!("view.maintenance_progress.metric.child_tables_done"), &p.child_tables_done),
                (key!("view.maintenance_progress.metric.child_table_oid"), &p.current_child_table_relid),
                (key!("view.maintenance_progress.metric.cost_delay_ms"), &p.cost_delay_ms),
            ]),
        ),
        PostgresMaintenanceWork::Cluster { progress: p } => (
            t!("view.maintenance_progress.entry.cluster"),
            phase_metrics([
                (key!("view.maintenance_progress.metric.heap_tuples_scanned"), &p.heap_tuples_scanned),
                (key!("view.maintenance_progress.metric.heap_tuples_written"), &p.heap_tuples_written),
                (key!("view.maintenance_progress.metric.heap_blocks_total"), &p.heap_blks_total),
                (key!("view.maintenance_progress.metric.heap_blocks_scanned"), &p.heap_blks_scanned),
                (key!("view.maintenance_progress.metric.index_rebuilds"), &p.index_rebuild_count),
            ]),
        ),
    }
}
