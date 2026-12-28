use culprit_model::plan::PortablePlan;
use culprit_model::plan::{
    CodecRegistration, ContributionInput, NativeOperand, NativePlanFacts, NativeRuntimeInputRelation, ParsedPlan,
    PlanCodec, PlanContributions, PlanCurrentTypeSchemaView, PlanInsight, PlanView, PlanWire, Probe, RuntimeInputs,
    SameInputFinding, TypeSchemaJson,
};
use culprit_model::{EngineId, EngineOwners, EngineRefusal, OwnerVisitor, OwnerWalkResult, PlanPolicy, Result};

use super::{AnyNativePlan, BuiltinPlan};

/// A plan that its own engine finished, as one of the plans of all engines.
pub fn lift_plan<Own: NativePlanFacts>(plan: PlanWire<Own>) -> Result<BuiltinPlan>
where
    AnyNativePlan: From<Own>,
{
    let (portable, native) = plan.into_parts();
    BuiltinPlan::from_parts(portable, native.map(AnyNativePlan::from))
}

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

/// Check a portable tree even when it has no native companion. The owner hooks describe producer facts.
pub(super) fn validate_portable(plan: &PortablePlan) -> Result<()> {
    #[derive(EngineOwners)]
    #[engine_owners(api = culprit_model, validate = Claims::check_producers)]
    struct Claims<'a>(
        #[engine_owners(ignore = "this pass checks only the facts claimed by registered codecs")] &'a PortablePlan,
    );

    impl Claims<'_> {
        fn check_producers(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
            visitor.in_owner(Some(self.0.engine.clone()), |visitor| claim_portable_owners(self.0, visitor))
        }
    }

    let claims = culprit_model::roster::collect_claims(&Claims(plan))?;
    culprit_model::roster::admit_claims(claims, |id| {
        if id == &plan.engine { Ok(()) } else { Err(EngineRefusal::InvalidSource) }
    })?;
    Ok(())
}

pub(super) fn claim_portable_owners(plan: &PortablePlan, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
    culprit_mssql_portable::plan::claim_portable_plan(plan, visitor)?;
    // The family check covers both wire-compatible owners. Heap counters belong to just one of them.
    culprit_yugabyte_portable::plan::claim_portable_plan(plan, visitor)?;
    culprit_postgres_portable::plan::claim_portable_plan(plan, visitor)?;
    culprit_mysql_portable::plan::claim_portable_plan(plan, visitor)?;
    culprit_sqlite_portable::plan::claim_portable_plan(plan, visitor)?;
    if plan.nodes().into_iter().any(|node| node.facts.temporary_table.is_some()) {
        visitor.check_context(|id| *id == culprit_mysql_portable::ID || *id == culprit_sqlite_portable::ID)?;
    }
    Ok(())
}

#[cfg(all(test, feature = "plan-codecs"))]
mod tests {
    use culprit_model::plan::{PlanTemporaryTableUse, Probe};

    use crate::{BuiltinPlan, PLAN_REGISTRATIONS};

    #[test]
    fn portable_producer_claims_are_checked_without_a_companion() {
        let input = "QUERY PLAN\n`--SCAN example";
        let probe = Probe::new(input, input, input, input, true).unwrap();
        let owner = PLAN_REGISTRATIONS.iter().find(|entry| *entry.id == culprit_sqlite_portable::ID).unwrap();
        let plan = (owner.codecs[0].codec.unwrap()).parse(&probe, owner.policy).unwrap().plan;
        let mut forged = plan.clone();
        forged.root.facts.temporary_table = Some(PlanTemporaryTableUse::Grouping);
        assert!(BuiltinPlan::new(forged.clone()).is_ok());
        forged.engine = culprit_mysql_portable::ID;
        assert!(BuiltinPlan::new(forged.clone()).is_ok());
        forged.engine = culprit_clickhouse_portable::ID;
        assert!(BuiltinPlan::new(forged).is_err());

        let mut forged = plan.clone();
        forged.root.facts.estimated_execution_mode = Some(culprit_model::plan::PlanExecutionMode::Row);
        assert!(BuiltinPlan::new(forged).is_err());

        let mut family = plan;
        family.engine = culprit_yugabyte_portable::ID;
        family.facts.jit_time_ms = Some(10.0);
        assert!(BuiltinPlan::new(family.clone()).is_ok());
        family.root.facts.heap_fetches = Some(1.0);
        assert!(BuiltinPlan::new(family.clone()).is_err());
        family.engine = culprit_postgres_portable::ID;
        assert!(BuiltinPlan::new(family).is_ok());
    }
}
