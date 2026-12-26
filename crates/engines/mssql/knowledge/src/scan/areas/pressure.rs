//! Capture wait totals and pressure evidence with independent coverage for each source.

use crate::resources::scan_pressure::history::CollectedPressure;
use crate::resources::scan_pressure::history::{HistoryRead, project_history};
use crate::resources::scan_pressure::signals::{oldest_transaction_signal, version_store_signal};

use std::time::SystemTime;

use crate::activity::reads::waits;
use crate::catalog::reads::server_start;
use crate::probe::Probe;
use crate::session::{ReadError, SqlServerSession};

async fn counters<R: SqlServerSession>(
    reader: &mut R,
) -> culprit_model::Result<crate::resources::reads::performance::PerformanceRead> {
    crate::resources::reads::performance::read(reader, crate::resources::reads::performance::MAX_COUNTERS).await
}

pub async fn collect(sessions: &impl crate::scan::ScanSessions, probe: &Probe) -> CollectedPressure {
    let history = history(sessions, probe).await;
    let mut captured = project_history(probe, history);
    let p = &mut captured.pressure;
    let coverage = &mut captured.coverage;
    p.base.signals.extend(crate::scan::areas::queues::application(sessions, probe, coverage).await);
    if let Some(compilers) = crate::scan::areas::compiler_gateways::collect(sessions, probe, coverage).await {
        p.base.signals.extend(compilers.signals);
        captured.compiler_gateways = Some(compilers.samples);
    }
    if let Some(topology) = crate::scan::areas::processors::collect(sessions, probe, coverage).await {
        (p.base.cpus, p.base.numa_nodes) = topology.application();
        if let Some(cpu) = topology.into_cpu_counters() {
            p.resource_counters.get_or_insert_with(Vec::new).push(cpu);
        }
    }
    let version_store = crate::scan::areas::version_store::application(sessions, probe, coverage).await;
    if let Some(bytes) = version_store.tempdb_bytes {
        p.base.signals.push(version_store_signal(bytes));
    }
    p.base.signals.extend(version_store.persistent_signal());
    let transactions = crate::scan::areas::open_transactions::collect(
        sessions,
        probe,
        coverage,
        version_store.tempdb_cleanup_context(),
    )
    .await;
    p.base.oldest_transaction = transactions.oldest;
    if let Some(seconds) = p.base.oldest_transaction.as_ref().map(|transaction| transaction.seconds) {
        p.base.signals.push(oldest_transaction_signal(seconds));
    }
    captured.cleanup = crate::cleanup::capture::ScanCleanup {
        persistent_versions: version_store.persistent,
        transactions: transactions.cleanup,
    };
    captured
}

/// Every projection uses one native wait snapshot, published only after its owner confirms close.
async fn history(sessions: &impl crate::scan::ScanSessions, probe: &Probe) -> HistoryRead {
    let mut reader = sessions.open(culprit_protocol::CollectionBudget::default());
    // Where the probe couldn't read the start of its server, this connection can't either.
    history_from(&mut reader, probe.is_azure_sql_database(), probe.started_at.is_ok()).await
}

/// `dated` also asks when this server started, because the totals can't be older.
pub async fn history_from<R: SqlServerSession>(reader: &mut R, azure: bool, dated: bool) -> HistoryRead {
    let scope = waits::Scope::for_scan(azure);
    let from = SystemTime::now();
    let waits =
        waits::read(reader, scope, crate::activity::reads::waits::MAX_WAIT_TYPES).await.map_err(ReadError::into_error);
    let until = SystemTime::now();
    // Only acquisition is timed here. No later pooled Probe supplies a native clock, reset or member.
    let wait_context = culprit_protocol::ObservationReadContext::collector(from, until).ok();
    let counters = match &waits {
        Err(error) if crate::session::stops_remaining_reads(error) => Err(error.clone()),
        _ => counters(reader).await,
    };
    let goes_on = counters.as_ref().err().is_none_or(|error| !crate::session::stops_remaining_reads(error));
    let started = match dated && goes_on && (waits.is_ok() || counters.is_ok()) {
        true => Some(server_start::read(reader).await),
        false => None,
    };
    if let Err(error) = crate::session::finish(reader, Ok(())).await {
        return HistoryRead { waits: Err(error.clone()), counters: Err(error), started: None, wait_context };
    }
    HistoryRead { waits, counters, started, wait_context }
}
