//! MySQL and MariaDB pressure signal and index-note metadata.

use culprit_model::catalog_key;
use culprit_model::i18n::CatalogKey;
use culprit_model::resources::{SignalRule, signal_id};

/// Message key (`since`, `key`) explaining why InnoDB requires an unread foreign-key backing index.
pub const REQUIRED_FOREIGN_KEY_NOTE: CatalogKey<'static> = catalog_key!("view.index_notes.foreign_key_innodb");

/// MySQL/MariaDB-declared pressure signal rules used by portable health normalization.
pub(super) const SIGNAL_RULES: &[SignalRule] = &[
    SignalRule::explain(signal_id::BUFFER_POOL_HIT, catalog_key!("health.explain.buffer_pool_hit")),
    SignalRule::explain(signal_id::TMP_DISK_TABLES, catalog_key!("health.explain.tmp_disk_tables")),
    SignalRule::explain(signal_id::ROW_LOCK_AVG, catalog_key!("health.explain.row_lock_avg")),
    SignalRule::explain(signal_id::MAX_USED_CONNECTIONS, catalog_key!("health.explain.max_used_connections")),
    SignalRule::explain(signal_id::THREAD_CACHE_MISSES, catalog_key!("health.explain.thread_cache_misses")),
    SignalRule::explain(signal_id::HISTORY_LENGTH, catalog_key!("health.explain.history_length")),
    SignalRule::NEW_CONNECTIONS,
    SignalRule::SESSION_LENGTH,
    SignalRule::SESSIONS_ABANDONED,
    SignalRule::DEADLOCKS,
    SignalRule::OLDEST_TRANSACTION,
];
