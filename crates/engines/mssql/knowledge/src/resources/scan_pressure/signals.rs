//! SQL Server source measurements for the portable health checks. Collection records scope, value
//! and typed context. The health checks alone decide whether an observation warrants a grade.
use crate::activity::waits::WaitTotals;
use culprit_model::{
    MeasurementScope, SignalScope,
    i18n::{Message, MessageValue},
    message,
    resources::{Signal, SignalUnit},
};
use std::collections::HashMap;

/// What the server's performance counters say. On Azure SQL Database they describe the server process behind the
/// database, which an elastic pool shares among all its databases: shown for context, labelled as the whole server's,
/// and never graded, since another database's scans would turn this one red. `seconds` have passed since the server
/// started, and the counters ran no longer than that.
pub fn counter_signals(c: &HashMap<String, f64>, azure: bool, seconds: Option<f64>) -> Vec<Signal> {
    let shared = || message!("provider.mssql.signal.shared");
    let whole = if azure { "server" } else { "other" };
    let mut signals = Vec::new();
    let seconds = seconds.filter(|seconds| *seconds > 0.0);
    let batches = c.get("Batch Requests/sec").copied().unwrap_or(0.0);
    let compilations = c.get("SQL Compilations/sec").copied();
    // SQL Compilations/sec counts recompiles too; they have other causes (changed statistics or schema, temporary
    // tables, OPTION (RECOMPILE)) and parameters don't remove them.
    let recompiles =
        c.get("SQL Re-Compilations/sec").copied().map(|value| compilations.map_or(value, |total| value.min(total)));
    let compiles = compilations.zip(recompiles).map(|(total, repeated)| total - repeated);
    if batches > 0.0 {
        if let Some(seconds) = seconds {
            let rate = Signal::new(
                culprit_model::resources::signal_id::BATCH_REQUESTS,
                message!("provider.mssql.signal.batch_requests", whole = MessageValue::keyword(whole)),
                batches / seconds,
                SignalUnit::PerSecond,
                SignalScope::Cumulative,
            );
            signals.push(if azure { rate.with_context(shared()) } else { rate });
        }
        if let Some(compiles) = compiles {
            let ratio = Signal::new(
                culprit_model::resources::signal_id::COMPILES_PER_BATCH,
                message!("provider.mssql.signal.plans_compiled", whole = MessageValue::keyword(whole)),
                compiles / batches * 100.0,
                SignalUnit::Percent,
                SignalScope::Cumulative,
            );
            signals.push(match (azure, seconds) {
                (true, _) => ratio.with_context(shared()),
                // Counts from this read establish a ratio, but neither its counter lifetime nor sustained load.
                (false, None) => ratio.with_context(message!("provider.mssql.signal.counter_lifetime_unknown")),
                (false, Some(_)) => ratio,
            });
        }
        if let Some(recompiles) = recompiles {
            let recompiled = Signal::new(
                culprit_model::resources::signal_id::RECOMPILES_PER_BATCH,
                message!("provider.mssql.signal.plans_recompiled", whole = MessageValue::keyword(whole)),
                recompiles / batches * 100.0,
                SignalUnit::Percent,
                SignalScope::Cumulative,
            );
            signals.push(if azure { recompiled.with_context(shared()) } else { recompiled });
        }
    }
    if let Some(ple) = c.get("Page life expectancy") {
        let life = Signal::new(
            culprit_model::resources::signal_id::PAGE_LIFE,
            message!("provider.mssql.signal.page_life", whole = MessageValue::keyword(whole)),
            *ple,
            SignalUnit::Seconds,
            SignalScope::Now,
        );
        signals.push(if azure {
            life.with_context(shared())
        } else {
            life.with_context(message!("provider.mssql.signal.page_life.healthy"))
        });
    }
    signals
}

/// Azure SQL Database's own figures for this database over the last hour: storage I/O against its tier's limit,
/// plus memory in use, for context. Individual samples establish pressure; a full cache is normal.
pub fn resource_signals(summary: &crate::resources::reads::history::Summary) -> Vec<Signal> {
    let mut signals = Vec::new();
    if let (Some(data_io), Some(peak)) = (summary.data_io, summary.data_io_peak) {
        let context = Message::sequence(
            vec![
                summary.data_io_accounting.meaning_message(),
                message!("provider.mssql.signal.data_io.healthy", peak = MessageValue::Digits(format!("{peak:.1}"))),
            ],
            " ",
        );
        signals.push(
            Signal::new(
                culprit_model::resources::signal_id::DATA_IO,
                summary.data_io_accounting.label_message(),
                data_io,
                SignalUnit::Percent,
                SignalScope::LastHour,
            )
            .with_context(context),
        );
    }
    if let Some(memory) = summary.memory {
        signals.push(
            Signal::new(
                culprit_model::resources::signal_id::MEMORY_USE,
                message!("provider.mssql.signal.memory_use"),
                memory,
                SignalUnit::Percent,
                SignalScope::LastHour,
            )
            .with_context(message!("provider.mssql.signal.memory_use.healthy")),
        );
    }
    signals
}

fn database_queue(key: &'static str, label: Message, count: f64) -> Signal {
    Signal {
        measurement_scope: Some(culprit_model::MeasurementScope::Database),
        ..Signal::new(key, label, count, SignalUnit::Count, SignalScope::Now)
    }
}

/// Queries waiting for a memory grant at the scan's instant.
pub fn pending_grants_signal(pending: f64) -> Signal {
    database_queue(
        culprit_model::resources::signal_id::MEMORY_GRANTS_PENDING,
        message!("provider.mssql.signal.grants_pending"),
        pending,
    )
    .with_context(message!("provider.mssql.signal.grants_pending.healthy"))
}

/// What the server counted of a wait, on Azure SQL Database what this database did, and the hours that it counted at the
/// most. Somebody may have cleared the totals since, so an hour had at least this much. `None` where nothing says since
/// when, and under an hour.
pub(crate) fn dated_wait(
    server: &culprit_model::ServerInfo,
    pressure: &culprit_model::resources::Pressure,
    key: &'static str,
    taken_at: &str,
) -> Option<(f64, f64)> {
    let reading = pressure.signal(&culprit_model::MetricKey::from_static(key))?;
    let scope = if server.on(culprit_model::Platform::AzureSqlDatabase) {
        MeasurementScope::Database
    } else {
        MeasurementScope::Server
    };
    let hours = reading.hours_at_most(taken_at).filter(|hours| *hours >= culprit_model::time::RATE_MIN_HOURS)?;
    (reading.scope == SignalScope::Cumulative
        && reading.measurement_scope == Some(scope)
        && reading.unit == SignalUnit::Milliseconds
        && reading.value.is_finite()
        && reading.value >= 0.0)
        .then_some((reading.value, hours))
}

/// The hours that the server counted its wait totals at the most.
pub(crate) fn wait_hours(scan: &culprit_check_kit::Scan<'_>) -> Option<f64> {
    let fields = scan.base().fields();
    let key = culprit_model::resources::signal_id::THREADPOOL_WAIT_MS;
    dated_wait(scan.server(), fields.pressure.as_ref()?, key, fields.taken_at.as_str()).map(|(_, hours)| hours)
}

/// Recorded cumulative waits retain their totals and shares. Who read them adds the time that they can have run.
/// Waits can be cleared independently of startup: https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-wait-stats-transact-sql
pub fn wait_total_signals(totals: &WaitTotals, azure: bool) -> Vec<Signal> {
    let mut out = Vec::new();
    let (wait, signal) = totals.values().fold((0.0, 0.0), |(w, s), (tw, ts, _)| (w + tw, s + ts));
    if wait > 0.0 {
        out.push(scheduling_share(signal, wait, SignalScope::Cumulative));
    }
    let counted = |signal| Signal {
        measurement_scope: Some(if azure { MeasurementScope::Database } else { MeasurementScope::Server }),
        ..signal
    };
    let threadpool = totals.get("THREADPOOL").map(|t| t.0).unwrap_or(0.0);
    // Totals since the start: one bad hour days ago and a steady trickle average to the same rate, so checks
    // say how much and since when instead of an hourly rate.
    out.push(counted(Signal::new(
        culprit_model::resources::signal_id::THREADPOOL_WAIT_MS,
        message!(
            "provider.mssql.signal.threadpool_wait_ms",
            whole = MessageValue::keyword(if azure { "other" } else { "instance" })
        ),
        threadpool,
        SignalUnit::Milliseconds,
        SignalScope::Cumulative,
    )));
    // Memory grants alone; the Memory category also holds allocation waits (CMEMTHREAD) and compile memory.
    let grants = totals.get("RESOURCE_SEMAPHORE").map(|t| t.0).unwrap_or(0.0);
    out.push(counted(Signal::new(
        culprit_model::resources::signal_id::GRANT_WAIT_MS,
        message!(
            "provider.mssql.signal.grant_wait_ms",
            whole = MessageValue::keyword(if azure { "other" } else { "instance" })
        ),
        grants,
        SignalUnit::Milliseconds,
        SignalScope::Cumulative,
    )));
    out
}

/// Requests in this database waiting for a worker at the scan's instant.
pub fn threadpool_now_signal(waiting: f64) -> Signal {
    database_queue(
        culprit_model::resources::signal_id::THREADPOOL_WAITING,
        message!("provider.mssql.signal.threadpool_waiting"),
        waiting,
    )
    .with_context(message!("provider.mssql.signal.threadpool_waiting.healthy"))
}

pub fn compilation_waiting_signal(waiting: f64, minimum_wait_ms: u32) -> Signal {
    database_queue(
        culprit_model::resources::signal_id::COMPILATION_WAITING,
        message!(
            "provider.mssql.signal.compilation_waiting",
            minimum = MessageValue::Duration(f64::from(minimum_wait_ms))
        ),
        waiting,
    )
    .with_context(message!(
        "provider.mssql.signal.compilation_waiting.context",
        minimum = MessageValue::Duration(f64::from(minimum_wait_ms))
    ))
}

/// tempdb's version store, which open snapshot transactions keep from shrinking.
pub fn version_store_signal(bytes: f64) -> Signal {
    Signal::new(
        culprit_model::resources::signal_id::VERSION_STORE,
        message!("provider.mssql.version_store"),
        bytes,
        SignalUnit::Bytes,
        SignalScope::Now,
    )
    .with_context(message!("provider.mssql.signal.version_store.healthy"))
}

/// How long the oldest open transaction has been open.
pub fn oldest_transaction_signal(seconds: f64) -> Signal {
    Signal::new(
        culprit_model::resources::signal_id::OLDEST_TRANSACTION,
        message!("provider.mssql.signal.oldest_transaction"),
        seconds,
        SignalUnit::Seconds,
        SignalScope::Now,
    )
    .with_context(message!("provider.mssql.signal.oldest_transaction.healthy"))
}

/// The counters' rates over a sample (`rate` of a counter, per second), and the scheduling share of its waits.
pub fn sampled_signals(
    rate: impl Fn(&str) -> Option<f64>,
    signal_total: f64,
    wait_total: f64,
    azure: bool,
) -> Vec<Signal> {
    let mut signals = Vec::new();
    if let Some(batches) = rate("Batch Requests/sec") {
        signals.push(Signal::new(
            "batch-requests",
            message!("provider.mssql.signal.batch_requests", whole = MessageValue::keyword("other")),
            batches,
            SignalUnit::PerSecond,
            SignalScope::Sampled,
        ));
        // Recompiles are counted in compilations too; plan reuse is about the first compile.
        if let Some(compiles) = rate("SQL Compilations/sec")
            .zip(rate("SQL Re-Compilations/sec"))
            .map(|(total, repeated)| (total - repeated).max(0.0))
            .filter(|_| batches > 0.0)
        {
            signals.push(Signal::new(
                "compiles-per-batch",
                message!("provider.mssql.signal.plans_compiled", whole = MessageValue::keyword("instance")),
                compiles / batches * 100.0,
                SignalUnit::Percent,
                SignalScope::Sampled,
            ));
        }
    }
    if let Some(recompiles) = rate("SQL Re-Compilations/sec") {
        signals.push(Signal::new(
            "recompiles",
            message!("provider.mssql.signal.recompiles"),
            recompiles,
            SignalUnit::PerSecond,
            SignalScope::Sampled,
        ));
    }
    if wait_total > 0.0 {
        signals.push(scheduling_share(signal_total, wait_total, SignalScope::Sampled));
    }
    if azure {
        signals.retain(|s| !matches!(s.key.as_str(), "batch-requests" | "compiles-per-batch" | "recompiles"));
    }
    signals
}

/// A wait composition, never CPU utilization or a CPU-pressure verdict, even in a short live sample.
pub fn scheduling_share(signal: f64, wait: f64, scope: SignalScope) -> Signal {
    Signal::new(
        culprit_model::resources::signal_id::SIGNAL_WAIT,
        message!("provider.mssql.signal.scheduling_share"),
        signal / wait * 100.0,
        SignalUnit::Percent,
        scope,
    )
    .with_context(message!("provider.mssql.signal.scheduling_share.healthy"))
}

/// Compiles Query Store retains for this database's user queries, and their elapsed time, first compile to `last`.
pub fn compile_signals(compiles: f64, ms: f64, first: &str, last: &str) -> Vec<Signal> {
    let context = message!(
        "provider.mssql.signal.compiles.context",
        first = MessageValue::Timestamp(first.to_owned()),
        last = MessageValue::Timestamp(last.to_owned())
    );
    vec![
        Signal::new(
            culprit_model::resources::signal_id::DATABASE_COMPILES,
            message!("provider.mssql.signal.compiles_recorded"),
            compiles,
            SignalUnit::Count,
            SignalScope::QueryHistory,
        )
        .with_context(context.clone()),
        Signal::new(
            culprit_model::resources::signal_id::DATABASE_COMPILE_TIME,
            message!("provider.mssql.signal.compile_time"),
            ms,
            SignalUnit::Milliseconds,
            SignalScope::QueryHistory,
        )
        .with_context(context),
    ]
}

/// The login counters count every database on the instance. On Azure SQL Database that instance is the server
/// process behind the database, shared by its elastic pool: shown for context, labelled as the whole server's and
/// never graded, since another database's logins would turn this one red.
pub fn connection_reuse_signals(logins: Option<f64>, resets: Option<f64>, shared: bool) -> Vec<Signal> {
    const MINIMUM_OBSERVED_CONNECTIONS: f64 = 1_000.0;
    let whole = if shared { "server" } else { "other" };
    let mut out = Vec::new();
    if let Some((logins, resets)) = logins.zip(resets)
        && logins + resets >= MINIMUM_OBSERVED_CONNECTIONS
    {
        let context = if shared {
            message!("provider.mssql.signal.shared")
        } else {
            message!("provider.mssql.signal.pooled_reuse.healthy")
        };
        out.push(
            Signal::new(
                culprit_model::resources::signal_id::POOLED_REUSE,
                message!("provider.mssql.signal.pooled_reuse", whole = MessageValue::keyword(whole)),
                resets / (logins + resets) * 100.0,
                SignalUnit::Percent,
                SignalScope::Cumulative,
            )
            .with_context(context),
        );
    }
    out
}
