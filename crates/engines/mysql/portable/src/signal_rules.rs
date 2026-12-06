//! MySQL and MariaDB pressure signal and index-note metadata.

use culprit_model::catalog_key;
use culprit_model::i18n::CatalogKey;
use culprit_model::resources::SignalRule;

/// Message key (`since`, `key`) explaining why InnoDB requires an unread foreign-key backing index.
pub const REQUIRED_FOREIGN_KEY_NOTE: CatalogKey<'static> = catalog_key!("view.index_notes.foreign_key_innodb");

/// MySQL/MariaDB-declared pressure signal rules used by portable health normalization.
pub const SIGNAL_RULES: &[SignalRule] = &[
    SignalRule::explain("buffer-pool-hit", catalog_key!("health.explain.buffer_pool_hit")),
    SignalRule::explain("tmp-disk-tables", catalog_key!("health.explain.tmp_disk_tables")),
    SignalRule::explain("row-lock-avg", catalog_key!("health.explain.row_lock_avg")),
    SignalRule::explain("max-used-connections", catalog_key!("health.explain.max_used_connections")),
    SignalRule::explain("thread-cache-misses", catalog_key!("health.explain.thread_cache_misses")),
    SignalRule::explain("history-length", catalog_key!("health.explain.history_length")),
    SignalRule::explain("deadlocks", catalog_key!("health.explain.deadlocks")),
];
