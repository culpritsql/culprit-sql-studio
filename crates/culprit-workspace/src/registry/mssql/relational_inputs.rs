//! A source-owned proof may honestly lack runtime values. Its canonical XML preserves attribute presence
//! after value redaction; STATISTICS XML from another acquisition never fills those absent attributes.

use culprit_model::Counter;
use culprit_mssql::plan_cache::definitions::scope::bind_retained_parameter_context;
use culprit_mssql::plan_cache::definitions::{MssqlCachedPayload, MssqlRetainedPlanDefinition};

use crate::capture_fixtures::object_definitions::tvp_loops::{TvpLoopCase, tvp_loop_evidence};
use culprit_core::telemetry::*;
use culprit_model::plan::facts::{PlanParameterComparison, PlanParameterValueState};
use culprit_model::{
    error_detail::DeliveryProblem,
    plan::{DefinitionPayload, digest},
};
#[cfg(feature = "collector")]
use culprit_native_collector::collector::{
    analytical::test_support::LocalCaptureFixture,
    outbox::{CompletedCaptureBudget, CompletedCaptureLookup},
};
#[cfg(feature = "collector")]
use std::time::Duration;
#[cfg(feature = "collector")]
use {
    culprit_model::{error::Result, limits::OperationGuard},
    culprit_portable_roster::BuiltinPlan as Plan,
    culprit_protocol::{ActivityWaitOwner, TelemetryStream},
};

#[cfg(feature = "mssql-native-tests")]
mod psp;
#[cfg(feature = "mssql-native-tests")]
mod scalar_grant;

#[cfg(feature = "mssql-native-tests")]
use super::MssqlBinding;
#[cfg(feature = "mssql-native-tests")]
use crate::{TelemetryProvider, TelemetryRequest};
#[cfg(feature = "mssql-native-tests")]
use culprit_native_collector::collector::capture::SourceFactory;
#[cfg(feature = "mssql-native-tests")]
use culprit_protocol::{CollectionBudget, CollectionSubject};

#[cfg(feature = "mssql-native-tests")]
struct OwnedSqlSource(MssqlBinding);

#[cfg(feature = "mssql-native-tests")]
#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for OwnedSqlSource {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn culprit_native_collector::collector::capture::CaptureAdmission<BuiltinCaptureFiles>> {
        crate::capture_fixture_roster()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.0.telemetry_source(TelemetryRequest::Ordinary(request))
    }
}

#[cfg(feature = "mssql-native-tests")]
fn owned_snapshot_request(dataset: SnapshotDataset) -> CollectionRequest {
    let provisional = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(dataset),
        budget: CollectionBudget::default(),
    };
    let recipe = crate::registry::registration(culprit_portable_roster::engine_ids::MSSQL)
        .unwrap()
        .telemetry_recipes()
        .to_vec()
        .into_iter()
        .find(|recipe| recipe.accepts(&provisional))
        .expect("snapshot recipe is a declared source");
    CollectionRequest { budget: provisional.budget.intersection(&recipe.budget), ..provisional }
}

#[derive(Clone, Copy)]
enum NativeValues {
    CompiledOnly,
    Both,
    RuntimeOnly,
}

fn original(values: NativeValues) -> (CollectionDescription, MssqlRetainedPlanDefinition) {
    let sql = "SELECT id FROM dbo.rows WHERE id=@p";
    let compiled = if matches!(values, NativeValues::RuntimeOnly) { "" } else { r#"ParameterCompiledValue="(1)""# };
    let runtime = if matches!(values, NativeValues::CompiledOnly) { "" } else { r#"ParameterRuntimeValue="(2)""# };
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF" RetrievedFromCache="true" StatementSubTreeCost="1"><QueryPlan>
<ParameterList><ColumnReference Column="@p" ParameterDataType="int" {compiled} {runtime}/></ParameterList>
<RelOp NodeId="7" PhysicalOp="Index Seek" LogicalOp="Index Seek" Parallel="false" EstimateRows="100" EstimatedRowsRead="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1000" ActualRowsRead="1000" ActualExecutions="1"/></RunTimeInformation><IndexScan><Object Database="[app]" Schema="[dbo]" Table="[rows]" Index="[ix_id]"/><SeekPredicates><SeekPredicateNew><SeekKeys><Prefix ScanType="EQ"><RangeColumns><ColumnReference Table="[rows]" Column="id"/></RangeColumns><RangeExpressions><ScalarOperator><Identifier><ColumnReference Column="@p"/></Identifier></ScalarOperator></RangeExpressions></Prefix></SeekKeys></SeekPredicateNew></SeekPredicates></IndexScan></RelOp>
</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    let (source, mut rows) = tvp_loop_evidence(TvpLoopCase::MissingBinding);
    let TelemetryRecord::ObjectDefinition(record) = rows.remove(0) else { panic!("retained native fixture") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
    )) = record.fact
    else {
        panic!("SQL Server native definition")
    };
    let mut definition = *definition;
    definition.context.identity.statement_start_bytes = 0;
    definition.context.identity.statement_end_bytes = -1;
    definition.context.query_hash = Some("0x0123456789ABCDEF".into());
    definition.context.source_text_bytes = Some(Counter::new(sql.encode_utf16().count() as u64 * 2));
    definition.context.source_text_complete = true;
    definition.module_parameters = None;
    definition.current_type_schema = None;
    definition.relational_input_proof = None;
    definition.parameter_context_proof = None;
    let original = culprit_mssql::plan_capture::original_statement_evidence(
        &xml,
        culprit_mssql::plan_capture::CachedInputContext {
            statement: &definition.context,
            module_parameters: None,
            text: Some(sql),
            origin: culprit_mssql::plan_capture::PlanInputOrigin::OriginalCapture {
                target: &source.target,
                partition: &source.partition,
            },
        },
    )
    .unwrap();
    definition.statement = MssqlCachedPayload {
        source_utf16_bytes: definition.context.source_text_bytes,
        native_sha256: Some(digest(sql.as_bytes())),
        payload: DefinitionPayload::sql_with_grammar(sql, culprit_mssql_portable::PROFILE.grammar()),
    };
    definition.batch_plan = MssqlCachedPayload {
        source_utf16_bytes: Some(Counter::new(xml.encode_utf16().count() as u64 * 2)),
        native_sha256: Some(digest(xml.as_bytes())),
        payload: culprit_plans::redact::plan_in(&xml, culprit_mssql_portable::PLAN_POLICY),
    };
    definition.parameter_context_proof =
        Some(bind_retained_parameter_context(&source, &definition, original.parameter_context.unwrap()).unwrap());
    assert!(definition.is_valid());
    (source, definition)
}

#[cfg(feature = "collector")]
async fn seal(source: &CollectionDescription, definition: &MssqlRetainedPlanDefinition) -> LocalCaptureFixture {
    let record = ObjectDefinitionRecord::new(
        "native-object-definitions".into(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlRetainedPlan(Box::new(definition.clone())),
        )),
    )
    .unwrap();
    LocalCaptureFixture::snapshot(source.clone(), vec![TelemetryRecord::ObjectDefinition(record)]).await
}

#[cfg(feature = "collector")]
async fn replay(fixture: &LocalCaptureFixture) -> Result<Plan> {
    let operation = OperationGuard::new(Duration::from_secs(5))?;
    fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_completed_snapshot(
            CompletedCaptureLookup {
                connection_id: "local-evidence",
                observation_id: &fixture.manifest.capture.observation_id,
            },
            SnapshotDataset::RetainedPlans,
            CompletedCaptureBudget::default(),
            operation.handle(),
            (),
            |original| {
                let [row] = original.records() else { panic!("one sealed definition") };
                original.reference(0)?.validate_canonical_record(original.source(), &row.record)?;
                let TelemetryRecord::ObjectDefinition(record) = &row.record else { panic!("sealed definition") };
                let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
                )) = &record.fact
                else {
                    panic!("SQL Server native definition")
                };
                culprit_core::analysis::mssql_plan_capture::parse_retained_definition(definition, original.source())
            },
        )
        .await
}

#[cfg(feature = "collector")]
#[tokio::test]
async fn absent_retained_runtime_stays_unavailable_through_canonical_payload_and_safe_proof_restore() {
    let (source, definition) = original(NativeValues::CompiledOnly);
    let fixture = seal(&source, &definition).await;
    let plan = replay(&fixture).await.unwrap();
    let context = plan.facts().parameter_context.as_ref().unwrap();
    assert_eq!(context, &definition.parameter_context_proof.as_ref().unwrap().context);
    let [parameter] = context.parameters.as_slice() else { panic!("one checked statement parameter") };
    assert_eq!(parameter.compiled, PlanParameterValueState::Recorded);
    assert_eq!(parameter.runtime, PlanParameterValueState::NotRecorded);
    assert_eq!(parameter.comparison, PlanParameterComparison::Unavailable);
    assert_eq!(parameter.integer_values_equal, None);
    let again = replay(&fixture).await.unwrap();
    assert_eq!(plan.facts().parameter_context, again.facts().parameter_context);
}
#[cfg(feature = "collector")]
#[tokio::test]
async fn retained_runtime_present_preserves_its_own_comparison_without_an_executed_companion() {
    let (source, definition) = original(NativeValues::Both);
    let fixture = seal(&source, &definition).await;
    let plan = replay(&fixture).await.unwrap();
    let context = plan.facts().parameter_context.as_ref().unwrap();
    assert_eq!(context, &definition.parameter_context_proof.as_ref().unwrap().context);
    let [parameter] = context.parameters.as_slice() else { panic!("one checked statement parameter") };
    assert_eq!(parameter.runtime, PlanParameterValueState::Recorded);
    assert_eq!(parameter.comparison, PlanParameterComparison::DifferentRepresentation);
    assert_eq!(parameter.integer_values_equal, Some(false));
    let file = fixture.manifest.files.iter().find(|file| file.stream == TelemetryStream::ObjectDefinitions).unwrap();
    std::fs::remove_file(fixture.capture_directory.join(&file.file)).unwrap();
    assert!(replay(&fixture).await.is_err(), "a previous successful replay supplies no substitute original");
}
#[test]
fn borrowed_runtime_claim_is_refused_even_if_a_structural_proof_digest_is_recomputed() {
    let (source, mut definition) = original(NativeValues::CompiledOnly);
    let mut context = definition.parameter_context_proof.take().unwrap().context;
    context.parameters[0].runtime = PlanParameterValueState::Recorded;
    context.parameters[0].comparison = PlanParameterComparison::DifferentRepresentation;
    context.parameters[0].integer_values_equal = Some(false);
    definition.parameter_context_proof = Some(bind_retained_parameter_context(&source, &definition, context).unwrap());
    assert!(definition.is_valid(), "a content digest alone is not native attribute evidence");
    let error =
        culprit_core::analysis::mssql_plan_capture::parse_retained_definition(&definition, &source).unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[test]
fn borrowed_compiled_claim_is_rejected_by_the_production_parser_even_with_a_recomputed_digest() {
    let (source, mut definition) = original(NativeValues::RuntimeOnly);
    let mut context = definition.parameter_context_proof.take().unwrap().context;
    assert_eq!(context.parameters[0].compiled, PlanParameterValueState::NotRecorded);
    context.parameters[0].compiled = PlanParameterValueState::Recorded;
    context.parameters[0].comparison = PlanParameterComparison::DifferentRepresentation;
    context.parameters[0].integer_values_equal = Some(false);
    definition.parameter_context_proof = Some(bind_retained_parameter_context(&source, &definition, context).unwrap());
    assert!(definition.is_valid());
    let error =
        culprit_core::analysis::mssql_plan_capture::parse_retained_definition(&definition, &source).unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[test]
fn a_false_absence_claim_cannot_hide_either_present_native_value_attribute() {
    for compiled in [true, false] {
        let (source, mut definition) = original(NativeValues::Both);
        let mut context = definition.parameter_context_proof.take().unwrap().context;
        if compiled {
            context.parameters[0].compiled = PlanParameterValueState::NotRecorded;
        } else {
            context.parameters[0].runtime = PlanParameterValueState::NotRecorded;
        }
        context.parameters[0].comparison = PlanParameterComparison::Unavailable;
        context.parameters[0].integer_values_equal = None;
        definition.parameter_context_proof =
            Some(bind_retained_parameter_context(&source, &definition, context).unwrap());
        assert!(definition.is_valid());
        let error =
            culprit_core::analysis::mssql_plan_capture::parse_retained_definition(&definition, &source).unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[cfg(feature = "collector")]
#[tokio::test]
async fn sealed_scalar_blocking_projection_requires_the_original_blocker_generation() {
    use crate::capture_fixtures::activity::scalar_blocking_activity_evidence;
    use culprit_core::blocking::analyze_activity_in;
    use culprit_protocol::blocking::HeadKind;

    for reused_session in [false, true] {
        let (source, mut rows) = scalar_blocking_activity_evidence();
        let TelemetryRecord::Activity(blocker) = &mut rows[1] else { panic!("original blocker") };
        let generation = blocker.key.session.clone();
        if reused_session {
            blocker.key.session.generation = "2020-01-01T11:02:00.0030000".into();
        }
        let fixture = LocalCaptureFixture::activity(source, rows).await;
        let operation = OperationGuard::new(Duration::from_secs(30)).unwrap();
        fixture
            .outbox
            .as_ref()
            .unwrap()
            .delivery()
            .with_completed_activity(
                CompletedCaptureLookup {
                    connection_id: "local-evidence",
                    observation_id: &fixture.manifest.capture.observation_id,
                },
                CompletedCaptureBudget::default(),
                operation.handle(),
                (),
                move |original| {
                    let frame = original.frame()?;
                    let roster = culprit_portable_roster::builtin_roster();
                    let owner = roster.require(&frame.source().target.engine())?;
                    let graph = analyze_activity_in(&frame, owner)?.expect("authenticated blocking edge");
                    let [chain] = graph.chains.as_slice() else { panic!("one native waiter") };
                    assert_eq!(frame.has_session_generation_authority(&generation), !reused_session);
                    assert_eq!(
                        chain.tree.owner.as_ref().and_then(ActivityWaitOwner::session).as_ref(),
                        Some(&generation)
                    );
                    assert_eq!(chain.tree.context.is_some(), !reused_session);
                    if !reused_session {
                        assert_eq!(chain.head_kind, HeadKind::IdleInTransaction);
                    }
                    Ok(())
                },
            )
            .await
            .unwrap();
    }
}
