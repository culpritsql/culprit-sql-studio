//! The wait report takes only evidence relevant to a source's caveats.
//! Native classifications are independent of presentation and catalog lookup.
use crate::recorded_waits::IntervalHistoryPolicy;
use culprit_model::ServerInfo;
use culprit_model::catalog::Setting;
use culprit_model::coverage::SourceOutcome;
use culprit_model::i18n::CatalogKey;
use culprit_model::waits::{NamedWait, WaitScope};

/// The denominator of measured database waits. A missing duration never turns a short
/// workload period into a lifetime rate, and a zero does not establish a sampled period.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DatabaseWaitWindow {
    Workload(Option<f64>),
    Uptime(Option<f64>),
}

impl DatabaseWaitWindow {
    pub fn for_scan(scan: &crate::Scan<'_>) -> Self {
        let fields = scan.base().fields();
        let hours = |duration: Option<f64>| {
            duration.filter(|value| value.is_finite() && *value >= culprit_model::time::RATE_MIN_HOURS)
        };
        if scan.engine().spec().rounds_windowed_workload_to_intervals()
            && scan.application_queries().any(|(_, query)| {
                query.waits.iter().any(|wait| wait.wait_ms.is_some_and(|ms| ms.is_finite() && ms > 0.0))
            })
        {
            Self::Workload(hours(fields.workload.as_ref().and_then(|workload| workload.measurement_hours())))
        } else {
            Self::Uptime(hours(fields.pressure.as_ref().and_then(|pressure| pressure.uptime_hours)))
        }
    }

    pub fn hours(self) -> Option<f64> {
        match self {
            Self::Workload(hours) | Self::Uptime(hours) => hours,
        }
    }
}

pub struct WaitReportInput<'a> {
    pub server: &'a ServerInfo,
    pub settings: &'a [Setting],
    pub sources: &'a [SourceOutcome],
    pub waits: &'a [NamedWait],
    pub scope: WaitScope,
}

impl WaitReportInput<'_> {
    pub fn setting(&self, name: &str) -> Option<&Setting> {
        Setting::named(self.settings, name)
    }

    pub fn source_outcome(&self, name: &str) -> Option<&SourceOutcome> {
        culprit_model::coverage::source_outcome(self.sources, name)
    }
}

/// The native source determines what a tile may infer from a wait measurement or a missing one.
#[derive(Clone, Copy)]
pub enum DashboardWaitPolicy {
    SampledSessions {
        timing_disabled: fn(&[Setting]) -> bool,
        missing: fn(&ServerInfo, &culprit_model::Profile, &[Setting]) -> culprit_model::reports::dashboard::Tile,
    },
    InstrumentedWaits {
        slow_log_locks: fn(&str, f64) -> String,
    },
    WaitCounters {
        database_only: fn(&ServerInfo) -> bool,
    },
    Unavailable {
        explanation: &'static str,
        source: Option<&'static str>,
    },
}

impl DashboardWaitPolicy {
    pub fn io_timing_disabled(self, settings: &[Setting]) -> bool {
        matches!(self, Self::SampledSessions { timing_disabled, .. } if timing_disabled(settings))
    }
}

pub struct WaitPolicy {
    pub dashboard: DashboardWaitPolicy,
    pub history: IntervalHistoryPolicy,
    pub local_words: Option<fn() -> String>,
    /// Exact saved catalog phrases can be displayed, but cannot select a mechanism.
    pub display_labels: &'static [CatalogKey<'static>],
    pub report_notes: fn(WaitReportInput<'_>) -> Vec<String>,
}

impl WaitPolicy {
    pub const UNAVAILABLE: Self = Self {
        dashboard: DashboardWaitPolicy::Unavailable {
            explanation: culprit_model::key!("view.dashboard.waits.none"),
            source: None,
        },
        history: IntervalHistoryPolicy::NONE,
        local_words: None,
        display_labels: &[],
        report_notes: |_| Vec::new(),
    };
}
