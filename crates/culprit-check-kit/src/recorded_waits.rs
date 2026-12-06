//! A native lock total is an observation, not a causal assignment to the statement's slow calls.
use culprit_model::{WorkloadKind, i18n::CatalogKey, waits::WaitClass, workload::QueryStat};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LockTotal {
    Measured(f64),
    Observed(f64),
}
impl LockTotal {
    pub fn milliseconds(self) -> f64 {
        match self {
            Self::Measured(ms) | Self::Observed(ms) => ms,
        }
    }
}

/// Which recorded wait source supplied a statement's aggregate wait totals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitSource {
    /// A retained interval-history store declared by the engine's policy.
    IntervalHistory,
    /// The engine's own statement counters or runtime views.
    Engine,
}
impl WaitSource {
    pub fn from_interval_history(interval_history: bool) -> Self {
        if interval_history { Self::IntervalHistory } else { Self::Engine }
    }
}

/// Engine-declared policy for retained interval-history workloads and their wording keys.
#[derive(Clone, Copy, Debug)]
pub struct IntervalHistoryPolicy {
    /// Whether a workload's declared kind comes from this engine's retained interval-history store.
    pub is_interval_history: fn(Option<WorkloadKind>) -> bool,
    /// Wording key for measured lock waits from the retained interval-history store (`waits`, `total`).
    pub chatty_locks_key: Option<CatalogKey<'static>>,
    /// Caveat wording key appended for compilation-step planning findings.
    pub planning_caveat_key: Option<CatalogKey<'static>>,
    /// Verification sentence key for retained interval-history workloads in run-variation findings.
    pub unstable_verify_key: Option<CatalogKey<'static>>,
    /// Rare-wait fix wording key when retained interval-history waits are already captured.
    pub unstable_waits_fix_key: Option<CatalogKey<'static>>,
    /// Whether this engine's run-variation fix prefers its interval-history waits wording over slow-wait logging.
    pub prefers_interval_waits_fix: bool,
    /// Headline window wording key when a windowed read rounds up to whole history intervals (`window`, `covered`).
    pub interval_window_key: Option<CatalogKey<'static>>,
}

impl IntervalHistoryPolicy {
    pub const NONE: Self = Self {
        is_interval_history: |_| false,
        chatty_locks_key: None,
        planning_caveat_key: None,
        unstable_verify_key: None,
        unstable_waits_fix_key: None,
        prefers_interval_waits_fix: false,
        interval_window_key: None,
    };

    pub fn is_interval_history(&self, kind: Option<WorkloadKind>) -> bool {
        (self.is_interval_history)(kind)
    }

    pub fn wait_source(&self, kind: Option<WorkloadKind>) -> WaitSource {
        WaitSource::from_interval_history(self.is_interval_history(kind))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RecordedLocks {
    pub source: WaitSource,
    pub total: LockTotal,
}
impl RecordedLocks {
    pub fn from_query<P, C, V, W: culprit_model::waits::RecordedWait, T>(
        query: &QueryStat<P, C, V, W, T>,
        source: WaitSource,
    ) -> Option<Self> {
        let total = if let Some(ms) = query.measured_wait_ms(WaitClass::Lock) {
            LockTotal::Measured(ms)
        } else {
            LockTotal::Observed(query.observed_wait_ms(WaitClass::Lock).filter(|ms| *ms > 0.0)?)
        };
        Some(Self { source, total })
    }
}
