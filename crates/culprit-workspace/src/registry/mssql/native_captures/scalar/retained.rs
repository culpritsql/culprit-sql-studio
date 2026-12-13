//! Match one native plan incarnation and refuse any substitute payload or runtime evidence.

use culprit_mssql::plan_cache::runtime::CachedStatementContext;

use culprit_mssql_portable::reports::statements::CachedStatementIdentity;

use super::*;
use culprit_model::Severity;
use culprit_portable_roster::BuiltinPlan as Plan;
mod source_parameters;

pub(super) struct Original {
    pub(super) owner: OwnedCaptures,
    pub(super) capture: Captured,
    pub(super) position: usize,
    statement: CachedStatementIdentity,
    original_parameter_context: Box<culprit_model::plan::facts::PlanParameterContext>,
    original_lookup_insights: Vec<culprit_plans::insights::PlanInsight>,
    cancellation: CollectionCancellation,
}
impl Original {
    pub async fn capture(probe: &Probe, run: &RecordedRun) -> Self {
        let mut owner = OwnedCaptures::new(probe.capture_provider()).unwrap();
        let capture = owner
            .capture(CollectionSelection::plain_snapshot(SnapshotDataset::RetainedPlans), probe.cancellation())
            .await
            .unwrap();
        Self::from_capture(owner, capture, run, probe.cancellation().clone())
    }
    pub(super) async fn capture_owned(mut owner: OwnedCaptures, run: &RecordedRun) -> Self {
        let capture = owner
            .capture(
                CollectionSelection::plain_snapshot(SnapshotDataset::RetainedPlans),
                &CollectionCancellation::default(),
            )
            .await
            .unwrap();
        Self::from_capture(owner, capture, run, CollectionCancellation::default())
    }
    pub(super) fn from_capture(
        owner: OwnedCaptures,
        capture: Captured,
        run: &RecordedRun,
        cancellation: CollectionCancellation,
    ) -> Self {
        let positions = capture
            .records
            .iter()
            .enumerate()
            .filter_map(|(position, row)| {
                let TelemetryRecord::ObjectDefinition(row) = &row.record else {
                    return None;
                };
                let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
                )) = &row.fact
                else {
                    return None;
                };
                (definition.context.identity.key().unwrap() == run.context.identity.key().unwrap()).then_some(position)
            })
            .collect::<Vec<_>>();
        let [position] = positions.as_slice() else {
            panic!("the actual source must retain the exact original scalar incarnation")
        };
        let position = *position;
        let plan = explain(&capture, position, &run.context.identity);
        let retained = plan.facts().parameter_context.as_ref().unwrap().clone();
        let original_lookup_insights = lookup_insights(&plan);
        // The executed STATISTICS XML and this retained native source are independent evidence. Presence and
        // unavailable states were checked against the retained payload itself; neither source repairs the other.
        eprintln!(
            "owned scalar native cache flags: executed={:?}, retained={:?}; retained runtime comparison available={}",
            run.plan.facts().parameter_context.as_ref().unwrap().retrieved_from_cache,
            retained.retrieved_from_cache,
            retained.parameters.iter().any(|parameter| parameter.integer_values_equal.is_some()),
        );
        Self {
            owner,
            capture,
            position,
            statement: run.context.identity.clone(),
            original_parameter_context: Box::new(retained),
            original_lookup_insights,
            cancellation,
        }
    }
    pub(super) fn explain(&self) -> Plan {
        explain(&self.capture, self.position, &self.statement)
    }
    pub async fn verify_after_actor_disappears(
        &mut self,
        fixture: &OwnedSourceFixture,
        database: &str,
        actor: ScalarActor,
    ) {
        let roster = culprit_portable_roster::builtin_roster();
        verify_scalar_actor_count(fixture, database, &actor, 0, &self.cancellation).await;
        self.owner.verify_retained(&self.capture).await.unwrap();
        let plan = self.explain();
        let context = plan.facts().parameter_context.as_ref().unwrap();
        assert_eq!(
            context,
            self.original_parameter_context.as_ref(),
            "the exact source-owned retained facts survive actor removal"
        );
        assert_eq!(
            serde_json::to_value(lookup_insights(&plan)).unwrap(),
            serde_json::to_value(&self.original_lookup_insights).unwrap(),
            "resolved history keeps its own original lookup evidence, without borrowing the executed plan's parameter facts"
        );
        assert!(
            culprit_core::analysis::plan_presentation::insights_in(
                culprit_core::analysis::plan_presentation::PlanInput::from_view(
                    culprit_core::engines::PlanView::resolve(&plan, &roster).unwrap()
                )
            )
            .unwrap()
            .items
            .iter()
            .filter(|insight| insight.rule.as_str() == "parameter-context")
            .all(|insight| insight.severity == Severity::Low && insight.impact == 0.0 && insight.fix_sql.is_none())
        );
    }
}

fn lookup_insights(plan: &Plan) -> Vec<culprit_plans::insights::PlanInsight> {
    let roster = culprit_portable_roster::builtin_roster();
    culprit_core::analysis::plan_presentation::insights_in(
        culprit_core::analysis::plan_presentation::PlanInput::from_view(
            culprit_core::engines::PlanView::resolve(plan, &roster).unwrap(),
        ),
    )
    .unwrap()
    .items
    .into_iter()
    .filter(|insight| insight.rule.as_str() == "key-lookups")
    .collect()
}

pub(super) fn retained_runtime_pair<'a>(
    retained: &'a Plan,
    live: &'a MssqlPlan,
) -> culprit_plans::plan_compare::NativeRuntimeInputPair<'a> {
    let retained_portable = retained.portable();
    let live_portable = live.portable();
    let relation = culprit_mssql_portable::plan::runtime_input_relation(
        (retained_portable, retained.mssql_facts()),
        (live_portable, live.native()),
    );
    culprit_plans::plan_compare::NativeRuntimeInputPair::from_native(retained_portable, live_portable, relation)
}

/// Only authenticated original records enter the native retained parser.
fn explain(capture: &Captured, position: usize, statement: &CachedStatementIdentity) -> Plan {
    let source = capture.source().unwrap();
    let row = &capture.records[position];
    capture.reference(position).unwrap().validate_canonical_record(source, &row.record).unwrap();
    let TelemetryRecord::ObjectDefinition(record) = &row.record else { panic!() };
    assert!(record.fact.native_plan_proofs_match(source));
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
    )) = &record.fact
    else {
        panic!()
    };
    assert_eq!(definition.context.identity.key().unwrap(), statement.key().unwrap());
    if definition.parameter_context_proof.is_none() {
        crate::capture_fixtures::scalar_plan_diagnostics::report(source, definition);
    }
    assert!(definition.parameter_context_proof.is_some());
    let plan = culprit_core::analysis::mssql_plan_capture::parse_retained_definition(definition, source).unwrap();
    source_parameters::assert_own_metadata(definition, &plan);
    let encoded = serde_json::to_string(&plan.facts().parameter_context).unwrap();
    assert!(!encoded.contains("ParameterCompiledValue") && !encoded.contains("ParameterRuntimeValue"));
    plan
}
pub(super) async fn verify_actor_present(fixture: &OwnedSourceFixture, database: &str, actor: &ScalarActor) {
    verify_scalar_actor_count(fixture, database, actor, 1, &CollectionCancellation::default()).await;
}

/// Activity/grant rows expose the original request SQL token, not a native plan incarnation. The execution
/// owner's before/final cache checks separately retain that incarnation; this one token join is shared.
pub(super) fn matches_native_statement(request: &ActivityObservation, statement: &CachedStatementContext) -> bool {
    request.is_valid()
        && request
            .statement_identity
            .as_ref()
            .zip(request.query_hash.as_deref())
            .is_some_and(|(identity, hash)| statement.matches_activity_statement(identity, hash))
}
