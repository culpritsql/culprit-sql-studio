//! SQL Server pressure signal normalization metadata.

use culprit_model::catalog_key;
use culprit_model::resources::SignalRule;

/// SQL Server-declared pressure signal rules used by portable health normalization.
pub const SIGNAL_RULES: &[SignalRule] = &[
    SignalRule {
        key: "signal-wait",
        explain: Some(catalog_key!("health.explain.signal_wait")),
        label: Some(catalog_key!("health.label.signal_wait")),
        shared_instance_only: false,
        watch_nonzero_now: false,
    },
    SignalRule {
        key: "batch-requests",
        explain: None,
        label: None,
        shared_instance_only: true,
        watch_nonzero_now: false,
    },
    SignalRule {
        key: "compiles-per-batch",
        explain: Some(catalog_key!("health.explain.compiles_per_batch")),
        label: None,
        shared_instance_only: true,
        watch_nonzero_now: false,
    },
    SignalRule {
        key: "recompiles-per-batch",
        explain: None,
        label: None,
        shared_instance_only: true,
        watch_nonzero_now: false,
    },
    SignalRule {
        key: "page-life",
        explain: Some(catalog_key!("health.explain.page_life")),
        label: None,
        shared_instance_only: true,
        watch_nonzero_now: false,
    },
    SignalRule {
        key: "new-connections",
        explain: Some(catalog_key!("health.explain.new_connections")),
        label: None,
        shared_instance_only: true,
        watch_nonzero_now: false,
    },
    SignalRule {
        key: "pooled-reuse",
        explain: Some(catalog_key!("health.explain.pooled_reuse")),
        label: None,
        shared_instance_only: true,
        watch_nonzero_now: false,
    },
    SignalRule::explain("sessions-abandoned", catalog_key!("health.explain.sessions_abandoned")),
    SignalRule::explain("version-store", catalog_key!("health.explain.version_store")),
    SignalRule::explain("threadpool-waits", catalog_key!("health.explain.threadpool_waits")),
    SignalRule::explain("deadlocks", catalog_key!("health.explain.deadlocks")),
    SignalRule {
        key: "threadpool-waiting",
        explain: None,
        label: None,
        shared_instance_only: false,
        watch_nonzero_now: true,
    },
    SignalRule {
        key: "memory-grants-pending",
        explain: None,
        label: None,
        shared_instance_only: false,
        watch_nonzero_now: true,
    },
];
