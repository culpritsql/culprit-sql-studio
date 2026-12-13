//! One confirmed wait and counter read supplies every history projection and its coverage.
use super::PressureReadings as PressureReading;
use super::signals::{connection_reuse_signals, counter_signals, wait_total_signals};
use crate::activity::waits;
use crate::probe::reads::Probe;
use crate::resources::reads::performance;
use crate::sources;
use culprit_model::Coverage;
use culprit_model::waits::WaitStat;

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
    pub wait_context: Option<culprit_protocol::ObservationReadContext>,
}

pub fn project_history(probe: &Probe, history: HistoryRead) -> CollectedPressure {
    let azure = probe.is_azure_sql_database();
    // Probe uses another pooled owner. Neither it nor these native rows establishes the counter lifetime.
    let mut pressure = PressureReading::default();
    let mut coverage = Coverage::default();
    let permission = |error: culprit_model::Error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    };
    let native_waits = history.waits.map_err(permission);
    let native_counters = history.counters.map_err(permission);
    pressure.wait_counters = Some(wait_snapshot(native_waits.as_ref(), history.wait_context));
    let _ = coverage.read(&sources::LOGINS, native_counters.as_ref().map(|_| ()).map_err(Clone::clone));
    if let Some(counters) = coverage.read(&sources::PERFORMANCE_COUNTERS, native_counters) {
        coverage.completed(&sources::PERFORMANCE_COUNTERS, counters.native_rows);
        let values = performance::application(&counters.sample.counters);
        pressure.base.signals.extend(connection_reuse_signals(
            values.get("Logins/sec").copied(),
            values.get("Connection Reset/sec").copied(),
            azure,
        ));
        pressure.base.signals.extend(counter_signals(&values, azure));
        pressure.resource_counters = Some(vec![counters.sample]);
    }
    let categories = if let Some(rows) = coverage.read_rows(&sources::WAITS, native_waits.clone()) {
        coverage.delivered(culprit_model::Capability::WaitStats);
        waits::categories(&waits::totals(&rows))
    } else {
        Vec::new()
    };
    if let Some(rows) = coverage.read_rows(&sources::WAIT_TOTALS, native_waits) {
        pressure.base.signals.extend(wait_total_signals(&waits::totals(&rows), azure));
    }
    CollectedPressure { pressure, waits: categories, coverage, cleanup: Default::default(), compiler_gateways: None }
}

fn wait_snapshot(
    rows: std::result::Result<&Vec<crate::activity::WaitSample>, &culprit_model::Error>,
    context: Option<culprit_protocol::ObservationReadContext>,
) -> crate::resources::scan_pressure::WaitCounterRead {
    use culprit_model::StateSourceCoverage;
    use culprit_protocol::CollectionStop;
    let (coverage, observations) = match rows {
        Ok(rows) => (StateSourceCoverage::collected(sources::WAITS.name.into(), rows.len() as u32), rows.clone()),
        Err(error) => (
            StateSourceCoverage::unavailable(
                sources::WAITS.name.into(),
                error.code,
                Some(CollectionStop::from_error(error)),
            ),
            Vec::new(),
        ),
    };
    crate::resources::scan_pressure::WaitCounterRead { context, coverage, observations }
}
