//! Read a plan only with the selected original's admitted owner and registered codecs.
use culprit_model::{
    Engine, EngineId, EngineOwners, PlanPolicy, Result,
    plan::{NativePlanFacts, PlanWire},
};
use culprit_plans::{DetectedFormat, PlanReadError, PlanReadStep, PlanScope, PlanSource};

pub struct RetainedPlans<'a, Facts: NativePlanFacts, Events: EngineOwners<EngineId> + 'static> {
    owner: Engine,
    scope: PlanScope<'a, Facts, Events>,
}

impl<'a, Facts: NativePlanFacts, Events: EngineOwners<EngineId> + 'static> RetainedPlans<'a, Facts, Events> {
    pub fn new(owner: Engine, scope: PlanScope<'a, Facts, Events>) -> Self {
        Self { owner, scope }
    }

    #[cfg(any(test, feature = "native-plan-codecs"))]
    pub fn require_codec(&self, tag: &str) -> Result<()> {
        self.scope.require_codec(&self.owner.id(), tag).map_err(|refusal| PlanReadError::from(refusal).into_error())
    }

    pub fn detect(&self, text: &str) -> Result<Option<DetectedFormat>> {
        retained(culprit_plans::detect_in(text, PlanSource::Retained(&self.owner.id()), false, self.scope))
    }

    pub fn parse(
        &self,
        text: &str,
        observe: impl FnMut(PlanReadStep, &'static PlanPolicy),
    ) -> Result<Option<PlanWire<Facts>>> {
        retained(
            culprit_plans::read_plan_in(text, PlanSource::Retained(&self.owner.id()), false, self.scope, observe)
                .map(Some),
        )
    }
}

fn retained<T>(result: std::result::Result<Option<T>, PlanReadError>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(value),
        Err(PlanReadError::Invalid(_)) => Ok(None),
        Err(refusal) => Err(refusal.into_error()),
    }
}
