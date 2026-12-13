//! Pair native waits and counters over the interval timed by the transport.
use super::signals::sampled_signals;
use crate::activity::reads::waits;
use crate::activity::{WaitSample as NativeWait, WaitScope, waits as projection};
use crate::resources::reads::performance;
use crate::resources::reads::performance::PerformanceRead;
use crate::session::{ReadError, SqlServerSession};
use culprit_model::waits::WaitSample;
use culprit_model::{Result, format, t};

pub struct SampleReading {
    scope: WaitScope,
    waits: Vec<NativeWait>,
    counters: PerformanceRead,
}

impl SampleReading {
    pub async fn read(reader: &mut impl SqlServerSession, azure_sql_database: bool) -> Result<Self> {
        let scope = WaitScope::for_scan(azure_sql_database);
        let waits = waits::read(reader, scope, waits::MAX_WAIT_TYPES).await.map_err(ReadError::into_error)?;
        let counters = performance::read(reader, performance::MAX_COUNTERS).await?;
        Ok(Self { scope, waits, counters })
    }
    pub fn finish(self, end: Self, taken_at: String, seconds: u32, elapsed: f64) -> Result<WaitSample> {
        if self.scope != end.scope {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        }
        if !elapsed.is_finite() || elapsed <= 0.0 {
            return Err(crate::row::invalid_data());
        }
        let azure = matches!(self.scope, WaitScope::Database);
        let deltas = projection::deltas(&self.waits, &end.waits)?;
        let (wait_total, signal_total) =
            deltas.values().fold((0.0, 0.0), |(wait, signal), (ms, signal_ms, _)| (wait + ms, signal + signal_ms));
        let categories = projection::categories(&deltas);

        let rates = performance::sampled_rates(&self.counters.sample.counters, &end.counters.sample.counters, elapsed);
        let rate = |name: &str| rates.get(name).copied();
        let signals = sampled_signals(rate, signal_total, wait_total, azure);
        let view = self.scope.view_name();
        Ok(WaitSample {
            engine: crate::ID,
            taken_at,
            seconds: elapsed,
            method: sample_method(view, seconds),
            total_ms: wait_total,
            categories,
            signals,
            active_sessions: None,
            notes: sample_notes(azure),
        })
    }
}

/// Describe both readings of the selected view and their requested interval.
pub fn sample_method(view: &str, seconds: u32) -> String {
    t!("provider.mssql.sample.method", view = view, seconds = format::digits(seconds.to_string()))
}

/// What a sample's reader should know: on SQL Server the wait counters are the whole instance's.
pub fn sample_notes(azure: bool) -> Vec<String> {
    if azure { Vec::new() } else { vec![t!("provider.mssql.sample.instance_wide")] }
}
