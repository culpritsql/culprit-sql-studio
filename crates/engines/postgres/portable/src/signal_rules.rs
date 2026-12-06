//! PostgreSQL pressure signal normalization metadata.

use culprit_model::catalog_key;
use culprit_model::resources::SignalRule;

/// PostgreSQL-declared pressure signal rules used by portable health normalization.
pub const SIGNAL_RULES: &[SignalRule] = &[
    SignalRule::explain("cache-hit", catalog_key!("health.explain.cache_hit")),
    SignalRule::explain("temp-bytes", catalog_key!("health.explain.temp_bytes")),
    SignalRule::explain("deadlocks", catalog_key!("health.explain.deadlocks")),
    SignalRule::explain("rollbacks", catalog_key!("health.explain.rollbacks")),
    SignalRule::explain("checkpoints-requested", catalog_key!("health.explain.checkpoints_requested")),
    SignalRule::explain("session-length", catalog_key!("health.explain.session_length")),
];
