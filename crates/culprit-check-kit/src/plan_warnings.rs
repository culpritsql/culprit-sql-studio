//! Owner-supplied meaning for an admitted plan warning.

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

pub trait NativeWarning: Send + Sync {
    fn owner(&self) -> &EngineId;
    fn meaning(&self) -> WarningAuthority;
    fn metrics(&self) -> Vec<MetricEvidence>;
    fn alternate_title(&self, _subject: &str) -> Option<String> {
        None
    }
    fn word(&self, context: &Wording<'_>, query: &str, tense: &str) -> Words;
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model, owner = Self::admission_owner)]
pub struct NativeNotice {
    #[engine_owners(ignore = "the registered warning supplies its owner through the sealed projection")]
    warning: Arc<dyn NativeWarning>,
}

impl NativeNotice {
    pub fn new(warning: Arc<dyn NativeWarning>) -> Self {
        Self { warning }
    }

    fn admission_owner(&self) -> Option<EngineId> {
        Some(self.warning.owner().clone())
    }

    pub fn warning(&self) -> &dyn NativeWarning {
        self.warning.as_ref()
    }
}

#[derive(Default)]
pub struct NativeWarnings {
    pub conversion: Option<(Option<u32>, Arc<dyn NativeWarning>)>,
    pub statistics: Option<Arc<dyn NativeWarning>>,
    pub feedback: Option<PlanInsight>,
}
