//! A workload's original measurement context is independent of its query evidence types.
use super::Workload;
use crate::time::{MeasurementContext, MeasurementPeriod, MeasurementSource, ResetMarker};
use crate::{DatabaseIdentity, MeasurementScope, Period, WorkloadKind};

fn counter_generation(value: &impl serde::Serialize) -> Option<String> {
    serde_json::to_vec(value).ok().map(|bytes| crate::plan::digest(&bytes))
}

impl MeasurementContext {
    /// Build a context from the original workload clocks, source and counter generations.
    pub fn workload<P, C, V, W, T>(
        identity: DatabaseIdentity,
        workload: &Workload<P, C, V, W, T>,
        taken_at: &str,
        requested_minutes: Option<u32>,
    ) -> Self {
        let mut source = workload
            .kind()
            .map(MeasurementSource::Workload)
            .unwrap_or_else(|| MeasurementSource::Named(workload.source.clone()));
        let hours = workload.measurement_hours().filter(|h| *h > 0.0);
        let bounds = workload
            .window_start
            .as_ref()
            .zip(workload.window_end.as_ref())
            .map(|(start, end)| Period { start: start.clone(), end: end.clone() });
        let invalid_bounds = bounds.as_ref().is_some_and(|p| p.hours() <= 0.0);
        let hours = hours.filter(|_| !invalid_bounds);
        let span = bounds.filter(|p| hours.is_some() && p.hours() > 0.0);
        let mut period = if workload.windowed {
            MeasurementPeriod::Window {
                span,
                hours,
                requested_minutes: if matches!(workload.kind(), Some(WorkloadKind::QueryLog)) {
                    None
                } else {
                    requested_minutes
                },
            }
        } else {
            MeasurementPeriod::Cumulative {
                // A cache's window_end can be the last execution, even on a later scan with no new calls.
                // Counter differences are bounded by collection times, not by the most recent execution.
                observed_at: taken_at.into(),
                hours,
            }
        };
        let inferred = workload.history_inputs.iter().any(|r| r.purpose == crate::BaselinePurpose::WindowInference);
        let mut reset =
            if workload.windowed || !matches!(workload.kind(), Some(WorkloadKind::StatementStats)) || inferred {
                // The oldest cached plan/digest is not a source-wide reset marker, nor is the earliest start the scan before
                // allowed (`infer_window`): a bound, not when the counters started.
                ResetMarker::Unknown
            } else {
                workload.window_start.clone().map(ResetMarker::At).unwrap_or(ResetMarker::Unknown)
            };
        let mut scope = MeasurementScope::Database;
        if let Some(counters) = &workload.counter_set {
            let members: Vec<_> = counters.members.keys().collect();
            source = MeasurementSource::Named(format!(
                "{}:{:?}:{}",
                workload.source,
                counters.scope,
                counter_generation(&members).unwrap_or_default()
            ));
            let known = counters.epochs_known();
            if known {
                reset =
                    counter_generation(&counters.members).map(ResetMarker::Generation).unwrap_or(ResetMarker::Unknown);
            } else {
                reset = ResetMarker::Unknown;
                scope = MeasurementScope::Unknown;
                if let MeasurementPeriod::Cumulative { hours, .. } = &mut period {
                    *hours = None;
                }
            }
        }
        Self { database: identity, source, population: workload.population.clone(), scope, period, reset }
    }
}
