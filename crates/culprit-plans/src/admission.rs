//! A caller's installed codecs and the admission policy for this operation.

use culprit_model::plan::{NativePlanFacts, PlanAdmission, PlanRegistration, PlanWire, WireShape};
use culprit_model::{EngineId, EngineOwners, EngineRefusal, ResolveResult};

use crate::insights::PlanInput;

pub use culprit_model::plan::{PlanReadError, PlanReadStep};

pub struct PlanScope<'r, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> {
    pub registrations: &'r [PlanRegistration<F, E>],
    pub admission: Option<&'r dyn PlanAdmission>,
}

impl<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> Copy for PlanScope<'_, F, E> {}
impl<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> Clone for PlanScope<'_, F, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'r, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> PlanScope<'r, F, E> {
    fn installed(&self, id: &EngineId) -> ResolveResult<&'r PlanRegistration<F, E>> {
        let registration = self.registrations.iter().find(|registration| registration.id == id).ok_or_else(|| {
            if self.admission.is_some() {
                EngineRefusal::ParserNotInstalled { id: id.clone() }
            } else {
                EngineRefusal::UnknownEngine { tag: id.as_str().into() }
            }
        })?;
        if registration.policy.id != id {
            return Err(EngineRefusal::InvalidSource);
        }
        Ok(registration)
    }

    pub(crate) fn registration(&self, id: &EngineId) -> ResolveResult<&'r PlanRegistration<F, E>> {
        if let Some(admission) = self.admission {
            admission.admit(id)?;
        }
        self.installed(id)
    }

    /// Confirm the registered native reader needed by a separately bound capture adapter.
    pub fn require_codec(&self, id: &EngineId, tag: &str) -> ResolveResult<()> {
        let registration = self.registration(id)?;
        if registration.codecs.iter().any(|entry| entry.tag == tag && entry.codec.is_some()) {
            Ok(())
        } else {
            Err(EngineRefusal::ParserNotInstalled { id: id.clone() })
        }
    }

    pub(crate) fn check_expected(&self, id: &EngineId, expected: Option<&EngineId>) -> culprit_model::Result<()> {
        if expected.is_some_and(|expected| id != expected) {
            return Err(culprit_model::Error::invalid(culprit_model::t!("engine.plans.source_engine_mismatch")));
        }
        Ok(())
    }

    pub fn admit_value(&self, value: &impl EngineOwners<EngineId>) -> ResolveResult<()> {
        let claims = culprit_model::roster::collect_claims(value)?;
        claims.admit(|id| self.admit(id), || EngineRefusal::InvalidSource)
    }

    /// A viewer returns display text. Derive insights again using only admitted plan facts.
    pub fn rebuild_returned(&self, shape: WireShape<'_>) -> culprit_model::Result<PlanWire<F>> {
        crate::finish_in(shape.decode_input_in(self, None)?, *self)
    }

    /// Check both companions and admit both inputs before deriving advice for either side.
    pub fn rebuild_returned_pair(&self, a: WireShape<'_>, b: WireShape<'_>) -> culprit_model::Result<[PlanWire<F>; 2]> {
        a.check_companion()?;
        b.check_companion()?;
        let a = a.decode_input_in(self, None)?;
        let b = b.decode_input_in(self, None)?;
        self.open_pair(&a, &b)?;
        Ok([crate::finish_in(a, *self)?, crate::finish_in(b, *self)?])
    }

    pub fn open<'p>(&self, plan: &'p PlanWire<F>) -> ResolveResult<PlanInput<'p>> {
        self.admit_value(plan)?;
        let policy = self.installed(plan.engine_id())?.policy;
        PlanInput::for_policy(plan.portable(), *policy)
    }

    pub fn open_pair<'p>(&self, a: &'p PlanWire<F>, b: &'p PlanWire<F>) -> ResolveResult<[PlanInput<'p>; 2]> {
        // Both structural checks precede either membership check.
        let a_claims = culprit_model::roster::collect_claims(a)?;
        let b_claims = culprit_model::roster::collect_claims(b)?;
        a_claims.admit(|id| self.admit(id), || EngineRefusal::InvalidSource)?;
        b_claims.admit(|id| self.admit(id), || EngineRefusal::InvalidSource)?;
        let a_policy = self.installed(a.engine_id())?.policy;
        let b_policy = self.installed(b.engine_id())?.policy;
        Ok([PlanInput::for_policy(a.portable(), *a_policy)?, PlanInput::for_policy(b.portable(), *b_policy)?])
    }
}

impl<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> PlanAdmission for PlanScope<'_, F, E> {
    fn admit(&self, id: &EngineId) -> ResolveResult<()> {
        self.registration(id).map(|_| ())
    }

    fn advice_fragments(&self, id: &EngineId) -> Option<culprit_model::AdviceFragmentSet> {
        self.registration(id).ok().map(|reg| reg.policy.dialect().advice_fragments())
    }
}
