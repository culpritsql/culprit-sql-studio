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

/// Derive whether a PostgreSQL backend is running from its request key and idle flag.
/// A present request means running (`Some(true)`); otherwise only an explicit idle state establishes `Some(false)`.
pub const fn actor_running(has_request: bool, idle: bool) -> Option<bool> {
    if has_request {
        Some(true)
    } else if idle {
        Some(false)
    } else {
        None
    }
}

/// Parse a native PostgreSQL actor elapsed-millisecond text counter when present and numeric.
pub fn actor_elapsed_ms(elapsed_ms: Option<&str>) -> Option<f64> {
    elapsed_ms.and_then(|value| value.parse().ok())
}

/// Project a maintenance progress point into `(phase_label, phase_fraction, phase_percent_basis)`.
pub fn maintenance_phase(
    point: &PostgresMaintenanceProgressObservation,
    view: &str,
) -> (String, Option<f64>, Option<String>) {
    let fraction = phase_fraction(point);
    (phase_label(point), fraction, fraction.map(|_| phase_percent_basis(view)))
}

/// Supply PostgreSQL's fallback note only when neither a maintenance phase nor a COPY note was observed.
pub fn fallback_note(phase: Option<&str>, note: Option<String>) -> Option<String> {
    if phase.is_none() && note.is_none() { Some(no_operator_progress()) } else { note }
}

pub enum CapturedPostgresPhase<'a, Work> {
    Maintenance { source: &'a str, point: Option<&'a PostgresMaintenanceProgressObservation> },
    CurrentWork { point: Option<(&'a str, &'a PostgresCopyProgress)>, snapshot: Box<Work> },
}

pub type PostgresProgressActor = (bool, bool, String, Option<String>, Option<String>, Option<String>);

#[allow(clippy::too_many_arguments)]
pub fn build_query_progress<Plan, Work, Page>(
    session: &str,
    observed_until: String,
    request_key: Option<String>,
    actor_info: Option<PostgresProgressActor>,
    phase_input: CapturedPostgresPhase<'_, Work>,
) -> culprit_protocol::query_progress::QueryProgress<Plan, Work, Page> {
    let mut progress = culprit_protocol::query_progress::QueryProgress::unobserved(session, crate::ID, observed_until);
    progress.request_key = request_key;
    if let Some((has_request, idle, state, sql, elapsed_raw, wait)) = actor_info {
        progress.running = actor_running(has_request, idle);
        progress.state = Some(state);
        progress.statement = sql;
        progress.elapsed_ms = actor_elapsed_ms(elapsed_raw.as_deref());
        progress.wait = wait;
    }
    match phase_input {
        CapturedPostgresPhase::Maintenance { source, point } => {
            if let Some(point) = point {
                let (label, fraction, basis) = maintenance_phase(point, source);
                progress.phase = Some(label);
                progress.phase_percent = fraction;
                progress.phase_percent_basis = basis;
            }
        }
        CapturedPostgresPhase::CurrentWork { point, snapshot } => {
            if let Some((observed_at, copy)) = point {
                progress.taken_at = observed_at.to_owned();
                progress.note = Some(copy_text(copy));
            }
            progress.current_work = Some(snapshot);
        }
    }
    progress.note = fallback_note(progress.phase.as_deref(), progress.note);
    progress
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

    #[test]
    fn actor_running_and_elapsed_ms_reflect_request_idle_and_numeric_bounds() {
        assert_eq!(actor_running(true, false), Some(true));
        assert_eq!(actor_running(true, true), Some(true));
        assert_eq!(actor_running(false, true), Some(false));
        assert_eq!(actor_running(false, false), None);

        assert_eq!(actor_elapsed_ms(Some("42.5")), Some(42.5));
        assert_eq!(actor_elapsed_ms(Some("not-a-number")), None);
        assert_eq!(actor_elapsed_ms(None), None);
    }

    #[test]
    fn maintenance_phase_and_fallback_note_cover_measured_unmeasured_and_copy_branches() {
        let mut point = PostgresMaintenanceProgressObservation {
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
            work: PostgresMaintenanceWork::Vacuum {
                progress: Box::new(crate::maintenance_progress::PostgresVacuumProgress {
                    heap_blks_scanned: Some("25".into()),
                    heap_blks_total: Some("100".into()),
                    ..Default::default()
                }),
            },
        };
        let (label, fraction, basis) = maintenance_phase(&point, "pg_stat_progress_vacuum");
        assert_eq!(label, "VACUUM: scanning heap");
        assert_eq!(fraction, Some(0.25));
        assert!(basis.as_deref().is_some_and(|text| text.contains("pg_stat_progress_vacuum")));

        point.phase = "initializing".into();
        let (label, fraction, basis) = maintenance_phase(&point, "pg_stat_progress_vacuum");
        assert_eq!(label, "VACUUM: initializing");
        assert_eq!(fraction, None);
        assert_eq!(basis, None);

        assert_eq!(fallback_note(None, None), Some(no_operator_progress()));
        assert_eq!(fallback_note(Some("VACUUM: scanning heap"), None), None);
        assert_eq!(fallback_note(None, Some("COPY FROM: 10 rows".into())), Some("COPY FROM: 10 rows".into()));
        assert_eq!(fallback_note(Some("VACUUM: scanning heap"), Some("existing".into())), Some("existing".into()));
    }
}
