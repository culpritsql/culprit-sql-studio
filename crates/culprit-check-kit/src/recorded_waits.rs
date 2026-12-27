//! A native lock total is an observation, not a causal assignment to the statement's slow calls.
use crate::compiling::CompilingWords;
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
    IntervalHistory(CatalogKey<'static>),
    /// The engine's own statement counters or runtime views.
    Engine,
}
impl WaitSource {
    pub fn label(self, server_name: &str) -> String {
        match self {
            Self::IntervalHistory(label) => culprit_model::i18n::t(label, &[]),
            Self::Engine => server_name.into(),
        }
    }
}

/// Engine-declared policy for retained interval-history workloads and their wording keys.
#[derive(Clone, Copy, Debug)]
pub struct IntervalHistoryPolicy {
    /// Only the engine that supplied the retained workload can name its interval store.
    pub interval_source: fn(Option<WorkloadKind>) -> Option<CatalogKey<'static>>,
    /// Wording key for measured lock waits from the retained interval-history store (`waits`, `total`).
    pub chatty_locks_key: Option<CatalogKey<'static>>,
    /// What it says about compilations. `None` if it plans its statements instead.
    pub compiling: Option<CompilingWords>,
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
        interval_source: |_| None,
        chatty_locks_key: None,
        compiling: None,
        unstable_verify_key: None,
        unstable_waits_fix_key: None,
        prefers_interval_waits_fix: false,
        interval_window_key: None,
    };

    pub fn is_interval_history(&self, kind: Option<WorkloadKind>) -> bool {
        (self.interval_source)(kind).is_some()
    }

    pub fn wait_source(&self, kind: Option<WorkloadKind>) -> WaitSource {
        (self.interval_source)(kind).map_or(WaitSource::Engine, WaitSource::IntervalHistory)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RecordedLocks {
    pub source: WaitSource,
    pub total: LockTotal,
}
impl RecordedLocks {
    pub fn from_query<P, C, V, W: culprit_model::waits::RecordedWait>(
        query: &QueryStat<P, C, V, W>,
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
