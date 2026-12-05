//! Owner-supplied meaning for an admitted plan warning.
use culprit_model::engine_owners::{ErasedEngineOwners, SharedEvidence};

use culprit_model::{
    EngineId, EngineOwners,
    finding::Confidence,
    plan::{PlanInsight, PlanWarning},
};
use std::sync::Arc;

use crate::{MetricEvidence, Wording, Words};

pub struct WarningAuthority {
    pub warning: PlanWarning,
    pub subject: Option<String>,
    pub subject_key: Option<String>,
    pub grades_elapsed: bool,
    pub informational: bool,
    pub confidence: Confidence,
}

pub trait NativeWarning: ErasedEngineOwners<EngineId> + Send + Sync {
    fn meaning(&self) -> WarningAuthority;
    fn metrics(&self) -> Vec<MetricEvidence>;
    fn alternate_title(&self, _subject: &str) -> Option<String> {
        None
    }
    fn word(&self, context: &Wording<'_>, query: &str, tense: &str) -> Words;
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct NativeNotice {
    warning: SharedEvidence<dyn NativeWarning>,
}

impl NativeNotice {
    pub fn new(warning: Arc<dyn NativeWarning>) -> Self {
        Self { warning: SharedEvidence(warning) }
    }

    pub fn warning(&self) -> &dyn NativeWarning {
        self.warning.0.as_ref()
    }
}

#[derive(Default)]
pub struct NativeWarnings {
    pub conversion: Option<(Option<u32>, Arc<dyn NativeWarning>)>,
    pub statistics: Option<Arc<dyn NativeWarning>>,
    pub feedback: Option<PlanInsight>,
}
