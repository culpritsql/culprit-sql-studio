//! Owner-supplied meaning for an admitted plan warning.

use culprit_model::{
    EngineId, EngineOwners, OwnerVisitor, OwnerWalkResult,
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

#[derive(Clone)]
pub struct NativeNotice(pub Arc<dyn NativeWarning>);

impl EngineOwners<EngineId> for NativeNotice {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.claim(self.0.owner())
    }
}

#[derive(Default)]
pub struct NativeWarnings {
    pub conversion: Option<(Option<u32>, Arc<dyn NativeWarning>)>,
    pub statistics: Option<Arc<dyn NativeWarning>>,
    pub feedback: Option<PlanInsight>,
}
