//! Lift an installed plan codec and its contributions into the selected plan union.

use culprit_model::plan::PortablePlan;
use culprit_model::plan::{
    CodecRegistration, ContributionInput, NativeOperand, NativePlanFacts, NativeRuntimeInputRelation, ParsedPlan,
    PlanCodec, PlanContributions, PlanCurrentTypeSchemaView, PlanInsight, PlanView, Probe, RuntimeInputs,
    SameInputFinding, TypeSchemaJson,
};
use culprit_model::{EngineRefusal, PlanPolicy, Result};

use super::AnyNativePlan;

pub(crate) trait Lift: 'static {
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
        requires_statement_binding: source.requires_statement_binding,
        tag: source.tag,
        label: source.label,
        priority: source.priority,
        detect: source.detect,
        preflight: source.preflight,
        codec: if source.codec.is_some() { Some(codec) } else { None },
    }
}

pub(super) const fn lift_hooks<L: Lift>() -> Option<&'static PlanContributions<AnyNativePlan>> {
    let Some(hooks) = L::HOOKS else {
        return None;
    };
    match (hooks.runtime_inputs.is_some(), hooks.project_type_schema.is_some()) {
        (true, true) => Some(&PlanContributions {
            runtime_inputs: Some(RuntimeInputs { compare: compare_runtime_inputs::<L>, judge_same: judge_same::<L> }),
            project_type_schema: Some(project_type_schema::<L>),
            insights: insights::<L>,
            view: view::<L>,
        }),
        (true, false) => Some(&PlanContributions {
            runtime_inputs: Some(RuntimeInputs { compare: compare_runtime_inputs::<L>, judge_same: judge_same::<L> }),
            project_type_schema: None,
            insights: insights::<L>,
            view: view::<L>,
        }),
        (false, true) => Some(&PlanContributions {
            runtime_inputs: None,
            project_type_schema: Some(project_type_schema::<L>),
            insights: insights::<L>,
            view: view::<L>,
        }),
        (false, false) => Some(&PlanContributions {
            runtime_inputs: None,
            project_type_schema: None,
            insights: insights::<L>,
            view: view::<L>,
        }),
    }
}

fn project_type_schema<L: Lift>(facts: &AnyNativePlan, words: &PlanCurrentTypeSchemaView) -> Option<TypeSchemaJson> {
    let project = L::HOOKS.and_then(|hooks| hooks.project_type_schema).expect("only installed hooks are lifted");
    project(L::project(facts)?, words)
}

fn compare_runtime_inputs<L: Lift>(
    (before, native_before): NativeOperand<'_, AnyNativePlan>,
    (after, native_after): NativeOperand<'_, AnyNativePlan>,
) -> NativeRuntimeInputRelation {
    let (Ok(native_before), Ok(native_after)) = (owner_facts::<L>(native_before), owner_facts::<L>(native_after))
    else {
        return NativeRuntimeInputRelation::Unavailable;
    };
    (runtime_inputs::<L>().compare)((before, native_before), (after, native_after))
}

fn judge_same<L: Lift>(runs: [(&PortablePlan, &str); 2]) -> Option<SameInputFinding> {
    (runtime_inputs::<L>().judge_same)(runs)
}

fn runtime_inputs<L: Lift>() -> &'static RuntimeInputs<L::Facts> {
    L::HOOKS.and_then(|hooks| hooks.runtime_inputs.as_ref()).expect("only installed hooks are lifted")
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
