//! The engine that `dev/new_engine_trial.py` adds. It speaks SQLite's SQL under a name of its own.

use culprit_model::{EngineId, PlanPolicy, ProductDescriptor, Profile};
use culprit_sqlite_portable::{PLAN_POLICY as SQLITE_PLANS, PROFILE as SQLITE};

pub const ID: EngineId = EngineId::from_static("seventh");

static PRODUCTS: &[ProductDescriptor] = &[ProductDescriptor { id: "seventh", label: "Seventh", ..SQLITE.products[0] }];

pub static PROFILE: Profile = Profile { id: &ID, debug_name: "Seventh", products: PRODUCTS, ..SQLITE };

pub static PLAN_POLICY: PlanPolicy = PlanPolicy { id: &ID, label: "Seventh", products: PRODUCTS, ..SQLITE_PLANS };

pub mod plan {
    use culprit_model::plan::{NoNativePlanFacts, PlanContributions};

    pub type OwnerFacts = NoNativePlanFacts;
    pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = None;
}
