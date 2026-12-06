//! Interpret native phase counters and COPY units for the selected running backend.
use crate::{
    maintenance_progress::{PostgresMaintenanceProgressObservation, PostgresMaintenanceWork},
    request_work::PostgresCopyProgress,
};
use culprit_model::{format::digits, t};

/// Postgres doesn't count rows per operator while a query runs; only these commands report how far along they are.
pub fn no_operator_progress() -> String {
    t!("provider.postgres.progress.no_operator_progress")
}

fn ratio(done: Option<f64>, total: Option<f64>) -> Option<f64> {
    match (done, total) {
        (Some(d), Some(t)) if t > 0.0 => Some((d / t).clamp(0.0, 1.0)),
        _ => None,
    }
}

/// A native COPY caption has exact row counts and is not a progress phase.
pub fn copy_text(progress: &PostgresCopyProgress) -> String {
    let step = format!("{} {}", progress.command.as_native(), progress.io_type.as_native());
    match progress.tuples_processed.as_deref().and_then(|value| value.parse::<u64>().ok()) {
        Some(n) => t!("provider.postgres.progress.copy_rows", step = step, n = n, count = digits(n.to_string())),
        None => step,
    }
}

fn number(value: &Option<String>) -> Option<f64> {
    value.as_deref()?.parse().ok()
}

pub fn phase_label(point: &PostgresMaintenanceProgressObservation) -> String {
    format!("{}: {}", point.command.as_native(), point.phase)
}

pub fn phase_percent_basis(view: &str) -> String {
    t!("provider.postgres.progress.basis", view = view)
}

pub fn phase_fraction(point: &PostgresMaintenanceProgressObservation) -> Option<f64> {
    match &point.work {
        PostgresMaintenanceWork::IndexBuild { progress } => {
            if point.phase.contains("scanning") {
                ratio(number(&progress.blocks_done), number(&progress.blocks_total))
            } else {
                ratio(number(&progress.tuples_done), number(&progress.tuples_total)).filter(|value| *value > 0.0)
            }
        }
        PostgresMaintenanceWork::Vacuum { progress } if point.phase == "scanning heap" => {
            ratio(number(&progress.heap_blks_scanned), number(&progress.heap_blks_total))
        }
        PostgresMaintenanceWork::Analyze { progress } if point.phase == "acquiring sample rows" => {
            ratio(number(&progress.sample_blks_scanned), number(&progress.sample_blks_total))
        }
        PostgresMaintenanceWork::Cluster { progress }
            if matches!(point.phase.as_str(), "seq scanning heap" | "index scanning heap") =>
        {
            ratio(number(&progress.heap_blks_scanned), number(&progress.heap_blks_total))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family::maintenance_command::MaintenanceCommand;
    use culprit_model::{ActivityKey, NativeActivityIdentity};

    #[test]
    fn phase_label_and_basis_format_native_command_phase_and_view() {
        let point = PostgresMaintenanceProgressObservation {
            observed_at: "2026-01-01T00:00:00Z".into(),
            actor: ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: "g1".into() },
                request: None,
                transaction: None,
            },
            statement: None,
            database_oid: "16384".into(),
            relation_oid: "24576".into(),
            index_oid: None,
            command: MaintenanceCommand::Vacuum,
            phase: "scanning heap".into(),
            work: PostgresMaintenanceWork::Vacuum { progress: Default::default() },
        };
        assert_eq!(phase_label(&point), "VACUUM: scanning heap");
        assert!(phase_percent_basis("pg_stat_progress_vacuum").contains("pg_stat_progress_vacuum"));
    }
}
