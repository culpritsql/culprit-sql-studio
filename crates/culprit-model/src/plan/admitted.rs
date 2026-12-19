//! Policy and ownership of a borrowed wire plan, shared by native checks and portable presentation.

use super::{NativePlanFacts, NoNativePlanFacts, PlanWire};
use crate::{
    EngineId, EngineRefusal, Error, PlanPolicy, ResolveResult, ResolvedEngine, Result, Roster,
    engine_owners::OwnerClaims,
    roster::{admit_claims, collect_claims},
    t,
};

/// Borrow a saved plan wire together with its admitted root and nested plan policies.
pub struct AdmittedPlan<'a, F: NativePlanFacts = NoNativePlanFacts> {
    wire: &'a PlanWire<F>,
    policy: PlanPolicy,
    native_owners: [Option<ResolvedEngine>; 6],
}

impl<F: NativePlanFacts> Clone for AdmittedPlan<'_, F> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<F: NativePlanFacts> Copy for AdmittedPlan<'_, F> {}

impl<'a, F: NativePlanFacts> AdmittedPlan<'a, F> {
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
