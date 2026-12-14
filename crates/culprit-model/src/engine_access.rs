//! Admitted engine policy and plan-policy handles passed to checks and helpers.

use std::borrow::Borrow;

use crate::{
    Ability, CheckSupport, EngineId, EngineRefusal, Error, GrammarProfile, PlanPolicy, Profile, ResolveResult,
    ResolvedEngine, Result, Roster,
    engine_owners::OwnerClaims,
    finding::CheckInfo,
    plan::{NativePlanFacts, NoNativePlanFacts, PlanWire},
    roster::{admit_claims, collect_claims},
    t,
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

/// Borrow a saved plan wire together with its admitted root and nested plan policies.
pub struct PlanView<'a, F: NativePlanFacts = NoNativePlanFacts> {
    wire: &'a PlanWire<F>,
    policy: PlanPolicy,
    native_owners: [Option<ResolvedEngine>; 6],
}

impl<F: NativePlanFacts> Clone for PlanView<'_, F> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<F: NativePlanFacts> Copy for PlanView<'_, F> {}

impl<'a, F: NativePlanFacts> PlanView<'a, F> {
    pub fn resolve(wire: &'a PlanWire<F>, roster: &Roster) -> ResolveResult<Self> {
        let claims = Self::collect_plan_claims(wire)?;
        let engine = roster.resolve(&wire.engine)?;
        let mut native_owners = [None; 6];
        let mut count = 0;
        admit_claims(claims, |id| {
            if *id != engine.id() {
                let owner = roster.resolve(id)?;
                if !native_owners[..count].contains(&Some(owner)) {
                    let Some(slot) = native_owners.get_mut(count) else {
                        return Err(EngineRefusal::InvalidSource);
                    };
                    *slot = Some(owner);
                    count += 1;
                }
            }
            Ok(())
        })?;
        Ok(Self { wire, policy: engine.plan_policy(), native_owners })
    }

    /// Reopen structurally valid evidence under its root policy. Use resolve to admit nested owners.
    pub fn open(wire: &'a PlanWire<F>, policy: PlanPolicy) -> Result<Self> {
        Self::collect_plan_claims(wire)?;
        if wire.engine != policy.id() {
            return Err(Error::invalid(t!("engine.plans.source_engine_mismatch")));
        }
        Ok(Self { wire, policy, native_owners: [None; 6] })
    }

    /// Only native owners attested by this view can supply a second plan policy.
    pub fn admitted_policy(&self, id: EngineId) -> Option<PlanPolicy> {
        if self.policy.id() == id {
            Some(self.policy)
        } else {
            self.native_owners.iter().flatten().find(|owner| owner.id() == id).map(|owner| owner.plan_policy())
        }
    }

    fn collect_plan_claims(wire: &PlanWire<F>) -> ResolveResult<OwnerClaims<EngineId>> {
        collect_claims(wire).map_err(Into::into)
    }

    pub fn wire(&self) -> &'a PlanWire<F> {
        self.wire
    }

    pub fn id(&self) -> EngineId {
        self.policy.id()
    }

    pub fn policy(&self) -> PlanPolicy {
        self.policy
    }
}

fn require_owner(id: impl Borrow<EngineId>, engine: ResolvedEngine) -> Result<()> {
    if id.borrow() != &engine.id() {
        return Err(crate::invalid_source());
    }
    Ok(())
}
