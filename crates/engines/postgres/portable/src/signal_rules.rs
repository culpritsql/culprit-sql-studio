//! PostgreSQL pressure signal normalization metadata.

use culprit_model::catalog_key;
use culprit_model::resources::{SignalRule, signal_id};

/// PostgreSQL-declared pressure signal rules used by portable health normalization.
pub(super) const SIGNAL_RULES: &[SignalRule] = &[
    SignalRule::explain(signal_id::CACHE_HIT, catalog_key!("core.engines.postgres.cache_hit")),
    SignalRule::explain(signal_id::TEMP_BYTES, catalog_key!("health.explain.temp_bytes")),
    SignalRule::explain(signal_id::ROLLBACKS, catalog_key!("health.explain.rollbacks")),
    SignalRule::explain(signal_id::CHECKPOINTS_REQUESTED, catalog_key!("health.explain.checkpoints_requested")),
    SignalRule::NEW_CONNECTIONS,
    SignalRule::SESSION_LENGTH,
    SignalRule::SESSIONS_ABANDONED,
    SignalRule::DEADLOCKS,
    SignalRule::OLDEST_TRANSACTION,
];
