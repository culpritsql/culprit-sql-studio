//! SQL Server pressure signal normalization metadata.

use culprit_model::catalog_key;
use culprit_model::platform::Platform;
use culprit_model::resources::{SignalRule, signal_id};

/// These instance readings cannot be attributed to a single Azure SQL Database.
const fn instance(rule: SignalRule) -> SignalRule {
    SignalRule { unavailable_on: Some(Platform::AzureSqlDatabase), ..rule }
}

pub(super) const SIGNAL_RULES: &[SignalRule] = &[
    SignalRule {
        label: Some(catalog_key!("health.label.signal_wait")),
        ..SignalRule::explain(signal_id::SIGNAL_WAIT, catalog_key!("health.explain.signal_wait"))
    },
    instance(SignalRule::new(signal_id::BATCH_REQUESTS)),
    instance(SignalRule::explain(signal_id::COMPILES_PER_BATCH, catalog_key!("health.explain.compiles_per_batch"))),
    instance(SignalRule::new(signal_id::RECOMPILES_PER_BATCH)),
    instance(SignalRule::explain(signal_id::PAGE_LIFE, catalog_key!("health.explain.page_life"))),
    instance(SignalRule::NEW_CONNECTIONS),
    instance(SignalRule::explain(signal_id::POOLED_REUSE, catalog_key!("core.engines.mssql.pooled_reuse"))),
    SignalRule::SESSION_LENGTH,
    SignalRule::SESSIONS_ABANDONED,
    SignalRule::explain(signal_id::VERSION_STORE, catalog_key!("health.explain.version_store")),
    SignalRule::explain(signal_id::THREADPOOL_WAITS, catalog_key!("health.explain.threadpool_waits")),
    SignalRule::DEADLOCKS,
    SignalRule::OLDEST_TRANSACTION,
    SignalRule::new(signal_id::COMPILATION_WAITING),
    SignalRule { watch_nonzero_now: true, ..SignalRule::new(signal_id::THREADPOOL_WAITING) },
    SignalRule { watch_nonzero_now: true, ..SignalRule::new(signal_id::MEMORY_GRANTS_PENDING) },
];
