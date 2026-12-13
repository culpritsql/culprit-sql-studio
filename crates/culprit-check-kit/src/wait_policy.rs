//! The wait report takes only evidence relevant to a source's caveats.
//! Native classifications are independent of presentation and catalog lookup.
use crate::recorded_waits::IntervalHistoryPolicy;
use culprit_model::ServerInfo;
use culprit_model::catalog::Setting;
use culprit_model::coverage::SourceOutcome;
use culprit_model::i18n::CatalogKey;
use culprit_model::waits::{NamedWait, WaitScope};
use culprit_protocol::wait_semantics::WaitRules;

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

#[derive(Clone, Copy)]
pub enum MissingWaitEvidence {
    SampledSessions,
    InstrumentedWaits,
    WaitCounters,
    Unavailable { explanation: &'static str, source: Option<&'static str> },
}

pub struct WaitPolicy {
    pub rules: WaitRules,
    pub missing: MissingWaitEvidence,
    pub history: IntervalHistoryPolicy,
    pub local_words: Option<fn() -> String>,
    /// Exact saved catalog phrases can be displayed, but cannot select a mechanism.
    pub display_labels: &'static [CatalogKey<'static>],
    pub report_notes: fn(WaitReportInput<'_>) -> Vec<String>,
}

impl WaitPolicy {
    pub const UNAVAILABLE: Self = Self {
        rules: WaitRules::NONE,
        missing: MissingWaitEvidence::Unavailable {
            explanation: culprit_model::key!("view.dashboard.waits.none"),
            source: None,
        },
        history: IntervalHistoryPolicy::NONE,
        local_words: None,
        display_labels: &[],
        report_notes: |_| Vec::new(),
    };
}
