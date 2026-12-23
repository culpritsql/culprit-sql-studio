//! Keep native wait sampling on the same connection across the requested delay.
use crate::read::NativeRead;
use culprit_model::waits::WaitSample;
use culprit_mssql_knowledge::activity::WaitScope;
use culprit_mssql_knowledge::resources::scan_pressure::sample::SampleReading;
use std::time::{Duration, Instant};

/// Two readings of wait totals and counters `seconds` apart; the difference is what happened in between.
pub(crate) async fn sample<R: NativeRead>(
    reader: &mut R,
    scope: WaitScope,
    seconds: u32,
) -> culprit_model::Result<WaitSample> {
    let started = Instant::now();
    let taken_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let first = SampleReading::read(reader, scope).await?;
    tokio::time::sleep(Duration::from_secs(u64::from(seconds))).await;
    let second = SampleReading::read(reader, scope).await?;
    first.finish(second, taken_at, seconds, started.elapsed().as_secs_f64().max(1.0))
}

#[cfg(test)]
use crate::probe::Probe;
#[cfg(test)]
use culprit_mssql_knowledge::resources::scan_pressure::history::project_history;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::signals::{
    oldest_transaction_signal, pending_grants_signal, resource_signals, threadpool_now_signal, version_store_signal,
};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::{
    sample::{sample_method, sample_notes},
    signals::{counter_signals, sampled_signals, wait_total_signals},
};
#[cfg(test)]
use culprit_mssql_knowledge::scan::areas::pressure::history_from;

#[cfg(test)]
mod tests;
