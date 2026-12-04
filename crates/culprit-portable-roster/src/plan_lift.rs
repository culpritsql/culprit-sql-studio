use culprit_model::plan::{
    CodecRegistration, ContributionInput, NativePlanFacts, ParsedPlan, PlanCodec, PlanContributions, PlanInsight,
    PlanView, Probe,
};
use culprit_model::{EngineRefusal, PlanPolicy, Result};

use super::AnyNativePlan;

pub(super) trait Lift: 'static {
    type Facts: NativePlanFacts;
    const HOOKS: Option<&'static PlanContributions<Self::Facts>>;

    fn wrap(facts: Self::Facts) -> AnyNativePlan;
    fn project(facts: &AnyNativePlan) -> Option<&Self::Facts>;
}

pub(super) struct LiftedCodec<L: Lift>(pub &'static CodecRegistration<L::Facts>);

impl<L: Lift> PlanCodec for LiftedCodec<L> {
    type Facts = AnyNativePlan;

    fn parse(&self, probe: &Probe<'_>, policy: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        let parsed = self.0.codec.expect("only installed codecs are lifted").parse(probe, policy)?;
        Ok(ParsedPlan { plan: parsed.plan, native: parsed.native.map(L::wrap) })
    }

    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>> {
        self.0.codec.expect("only installed codecs are lifted").redact_raw(text, policy)
    }
}

pub(super) const fn lift_codec<L: Lift>(codec: &'static LiftedCodec<L>) -> CodecRegistration<AnyNativePlan> {
    let source = codec.0;
    CodecRegistration {
        tag: source.tag,
        label: source.label,
        priority: source.priority,
        detect: source.detect,
        preflight: source.preflight,
        codec: if source.codec.is_some() { Some(codec) } else { None },
    }
}

pub(super) const fn lift_hooks<L: Lift>() -> Option<&'static PlanContributions<AnyNativePlan>> {
    if L::HOOKS.is_none() {
        return None;
    }
    Some(&PlanContributions { insights: insights::<L>, view: view::<L> })
}

fn owner_facts<L: Lift>(facts: Option<&AnyNativePlan>) -> Result<Option<&L::Facts>> {
    facts.map(|facts| L::project(facts).ok_or_else(|| EngineRefusal::InvalidSource.into())).transpose()
}

fn insights<L: Lift>(
    input: ContributionInput<'_>,
    facts: Option<&AnyNativePlan>,
    output: &mut Vec<PlanInsight>,
) -> Result<()> {
    (L::HOOKS.expect("only installed hooks are lifted").insights)(input, owner_facts::<L>(facts)?, output)
}

fn view<L: Lift>(input: ContributionInput<'_>, facts: Option<&AnyNativePlan>, output: &mut PlanView) -> Result<()> {
    (L::HOOKS.expect("only installed hooks are lifted").view)(input, owner_facts::<L>(facts)?, output)
}
