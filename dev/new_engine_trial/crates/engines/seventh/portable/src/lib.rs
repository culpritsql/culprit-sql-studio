//! The engine that `dev/new_engine_trial.py` adds. It speaks SQLite's SQL: the script copies these policies.

use culprit_model::EngineId;

pub mod advice_fragments;
#[cfg(feature = "native-profile")]
mod brief_rules;
mod dialect;
mod profile;
mod query_log;

#[cfg(feature = "native-profile")]
pub use brief_rules::BRIEF_RULES;
pub use dialect::GRAMMAR;
pub use profile::{PLAN_POLICY, PROFILE};

pub const ID: EngineId = EngineId::from_static("seventh");

pub mod plan {
    pub(crate) mod redaction;

    use culprit_model::plan::{NoNativePlanFacts, PlanContributions};

    pub type OwnerFacts = NoNativePlanFacts;
    pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = None;
}
