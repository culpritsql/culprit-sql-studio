//! One confirmed wait and counter read supplies every history projection and its coverage.
use super::signals::{connection_reuse_signals, counter_signals, wait_total_signals};
use super::{MssqlPoolCurrentAuthority, PressureReadings as PressureReading, WaitCounterSnapshot};
use crate::activity::waits;
use crate::catalog::reads::server_start::ServerStart;
use crate::probe::reads::Probe;
use crate::resources::reads::performance;
use crate::sources;
use culprit_model::waits::WaitStat;
use culprit_model::{Coverage, SignalScope};

/// Independent reads contribute their own coverage even when another acquisition fails.
pub struct CollectedPressure {
    pub pressure: PressureReading,
    pub waits: Vec<WaitStat>,
    pub coverage: Coverage,
    pub cleanup: crate::cleanup::capture::ScanCleanup,
    pub compiler_gateways: Option<Vec<crate::request_work::compiler::GatewaySample>>,
}

pub struct HistoryRead {
    pub waits: culprit_model::Result<Vec<crate::activity::WaitSample>>,
    pub counters: culprit_model::Result<performance::PerformanceRead>,
    /// When the server started that answered them. `None` where nobody asked.
    pub started: Option<culprit_model::Result<ServerStart>>,
    pub wait_context: Option<culprit_protocol::ObservationReadContext>,
}

pub fn project_history(probe: &Probe, history: HistoryRead) -> CollectedPressure {
    let azure = probe.is_azure_sql_database();
    // Probe uses another pooled owner, so its start may be another server's. The history brings its own.
    let mut pressure = PressureReading::default();
    let mut coverage = Coverage::default();
    let permission = |error: culprit_model::Error| crate::sources::permission_hint(error, || probe.grant_hint());
    let native_waits = history.waits.map_err(permission);
    let native_counters = history.counters.map_err(permission);
    let started = history.started.and_then(|started| match started.map_err(permission) {
        Ok(started) => Some(started),
        Err(error) => {
            coverage.source_failed(&sources::SERVER_START, &error);
            None
        }
    });
    let _ = coverage.read(&sources::LOGINS, native_counters.as_ref().map(|_| ()).map_err(Clone::clone));
    if let Some(counters) = coverage.read(&sources::PERFORMANCE_COUNTERS, native_counters) {
        coverage.completed(&sources::PERFORMANCE_COUNTERS, counters.native_rows);
        let values = performance::application(&counters.sample.counters);
        pressure.base.signals.extend(connection_reuse_signals(
            values.get("Logins/sec").copied(),
            values.get("Connection Reset/sec").copied(),
            azure,
        ));
        pressure.base.signals.extend(counter_signals(&values, azure, started.as_ref().map(|started| started.seconds)));
        pressure.resource_counters = Some(vec![counters.sample]);
    }
    let categories = match &native_waits {
        Ok(rows) => {
            coverage.completed(&sources::WAITS, rows.len());
            coverage.delivered(culprit_model::Capability::WaitStats);
            coverage.completed(&sources::WAIT_TOTALS, rows.len());
            let totals = waits::totals(rows);
            pressure.base.signals.extend(wait_total_signals(&totals, azure));
            waits::categories(&totals)
        }
        Err(error) => {
            coverage.source_failed(&sources::WAITS, error);
            coverage.source_failed(&sources::WAIT_TOTALS, error);
            Vec::new()
        }
    };
    if let Some(started) = &started {
        let totals = pressure.base.signals.iter_mut().filter(|signal| signal.scope == SignalScope::Cumulative);
        totals.for_each(|signal| signal.counted_from = Some(started.from.clone()));
    }
    pressure.wait_counters = Some(wait_snapshot(native_waits, history.wait_context));
    CollectedPressure { pressure, waits: categories, coverage, cleanup: Default::default(), compiler_gateways: None }
}

fn wait_snapshot(
    rows: culprit_model::Result<Vec<crate::activity::WaitSample>>,
    context: Option<culprit_protocol::ObservationReadContext>,
) -> WaitCounterSnapshot<MssqlPoolCurrentAuthority> {
    use culprit_model::StateSourceCoverage;
    use culprit_protocol::CollectionStop;
    let (coverage, observations) = match rows {
        Ok(rows) => (
            StateSourceCoverage::collected(sources::WAITS.name.into(), rows.len() as u32),
            rows.into_iter().map(Into::into).collect(),
        ),
        Err(error) => (
            StateSourceCoverage::unavailable(
                sources::WAITS.name.into(),
                culprit_model::SourceFailure::of(&error, crate::rights::STATE),
                Some(CollectionStop::from_error(&error)),
            ),
            Vec::new(),
        ),
    };
    WaitCounterSnapshot { pool_current: None, context, sources: vec![coverage], observations, read_complete: true }
}

#[cfg(test)]
mod tests;
