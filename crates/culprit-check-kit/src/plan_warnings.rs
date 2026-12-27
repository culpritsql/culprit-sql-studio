//! Owner-supplied meaning for an admitted plan warning.
use culprit_model::engine_owners::{ErasedEngineOwners, SharedEvidence};

use culprit_model::{
    EngineId, EngineOwners,
    catalog::{StatisticsInfo, TableStat},
    finding::Confidence,
    plan::{PlanInsight, PlanWarning, PortablePlan},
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

/// A plan with its statement, and what else of the scan a warning about it needs.
#[derive(Clone, Copy)]
pub struct WarnedPlan<'a> {
    pub plan: &'a PortablePlan,
    /// The scan's name for the statement.
    pub statement: &'a str,
    pub parameters: Option<&'a str>,
    /// What the rules for the plans of every engine found in it.
    pub insights: &'a [PlanInsight],
    pub statistics: &'a [StatisticsInfo],
    pub tables: &'a [TableStat],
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
