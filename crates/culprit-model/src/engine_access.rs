//! Admitted engine policy and plan-policy handles passed to checks and helpers.

use std::borrow::Borrow;

pub use crate::plan::AdmittedPlan as PlanView;
use crate::{
    Ability, CheckSupport, EngineId, Error, GrammarProfile, Profile, ResolvedEngine, Result, Roster,
    finding::CheckInfo,
    plan::{NativePlanFacts, PlanWire},
};

/// The check catalog for the caller's admitted engines.
#[derive(Clone, Copy)]
pub enum CheckEngines<'a> {
    Admitted(&'a Roster),
}

impl<'a> CheckEngines<'a> {
    pub fn roster(self) -> &'a Roster {
        let Self::Admitted(roster) = self;
        roster
    }

    pub fn plans(self) -> CheckPlans<'a> {
        let Self::Admitted(roster) = self;
        CheckPlans::new(roster)
    }

    pub fn where_supported(self, predicate: impl Fn(CheckSupport) -> bool) -> Vec<EngineId> {
        let Self::Admitted(roster) = self;
        roster.engines_where(predicate)
    }

    pub fn restrict(self, mut info: CheckInfo) -> CheckInfo {
        let Self::Admitted(roster) = self;
        info.engines.retain(|id| roster.resolve(id).is_ok());
        info
    }
}

/// The admitted engine policy for a check and its helpers.
#[derive(Clone, Copy)]
pub struct EngineAccess {
    engine: ResolvedEngine,
}

impl EngineAccess {
    pub fn admitted(engine: ResolvedEngine) -> Self {
        Self { engine }
    }

    pub fn resolved(self) -> ResolvedEngine {
        self.engine
    }

    pub fn id(self) -> EngineId {
        self.engine.id()
    }

    pub fn profile(self) -> &'static Profile {
        self.engine.spec()
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.engine.grammar()
    }

    pub fn require_owner(self, id: impl Borrow<EngineId>) -> Result<()> {
        require_owner(id, self.engine)
    }

    /// Preparation must preserve the admitted snapshot owner.
    pub fn after_prepare(&mut self, id: impl Borrow<EngineId>) -> Result<()> {
        self.require_owner(id)
    }

    pub fn refused(self, ability: Ability) -> Error {
        self.engine.refused(ability)
    }
}

/// Bind a check's plan to the admitted plan policy without exposing the roster.
#[derive(Clone, Copy)]
pub struct CheckPlans<'a>(&'a Roster);

impl<'a> CheckPlans<'a> {
    pub fn new(roster: &'a Roster) -> Self {
        Self(roster)
    }

    #[doc(hidden)]
    pub fn roster(self) -> &'a Roster {
        self.0
    }

    pub fn plan_view<'p, F: NativePlanFacts>(self, plan: &'p PlanWire<F>) -> Result<Option<PlanView<'p, F>>> {
        PlanView::resolve(plan, self.0).map(Some).map_err(Into::into)
    }
}

fn require_owner(id: impl Borrow<EngineId>, engine: ResolvedEngine) -> Result<()> {
    if id.borrow() != &engine.id() {
        return Err(crate::invalid_source());
    }
    Ok(())
}
