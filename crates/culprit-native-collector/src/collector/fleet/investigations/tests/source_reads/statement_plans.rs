//! The answer about query memory names statements, and one further question asks for their plans.
use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_core::telemetry::EngineDiagnosis;
use culprit_mssql::{
    diagnostic_report::MssqlDiagnosticReport,
    plan_cache::{definitions::MssqlStatementPlan, reads::statement_plans::fixture},
    request_work::mssql_request_statement_identity,
    source_read::statement_definitions::STATEMENT_DEFINITIONS_SOURCE,
};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions);

/// The server still has a plan for every statement of the question.
pub(in crate::collector::fleet::investigations) fn frame(
    focus: &SourceReadFocus,
    execution: &LocalResourceReadScope,
) -> Frame {
    let SourceReadPrerequisite::Mssql(proof) = &focus.prerequisite else { panic!() };
    let records = proof.statements().unwrap().iter().enumerate().map(|(place, statement)| {
        let plan = MssqlStatementPlan { place: place as u32, locator: statement.locator.clone(), ..fixture::plan() };
        let fact = ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlStatementPlan(Box::new(plan))));
        let record = ObjectDefinitionRecord::new(STATEMENT_DEFINITIONS_SOURCE.into(), fact).unwrap();
        TelemetryRecord::ObjectDefinition(record)
    });
    let records: Vec<_> = records.collect();
    let at = "2020-01-01T12:00:04Z".to_owned();
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
        records: records.len() as u32,
        observed_from: at.clone(),
        observed_until: at.clone(),
        sources: vec![StateSourceCoverage::observed(STATEMENT_DEFINITIONS_SOURCE.into(), records.len() as u32, true)],
    };
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition.clone(),
        database_writable: Some(execution.database_writable),
        observed_from: at.clone(),
        observed_until: at,
    };
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: SourcePartition::Target,
            source: STATEMENT_DEFINITIONS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::source_read(snapshot, focus.question, focus.key().unwrap(), context),
        },
        records,
    }
}

/// A request that waits for query memory, with the handle of its text as a server gives it.
async fn fixture() -> Harness {
    let mut fixture = super::super::request_memory::fixture().await;
    let TelemetryRecord::Activity(row) = &mut fixture.backend.activity.records[0] else { panic!() };
    row.statement_identity = mssql_request_statement_identity(&format!("0x{}", "02".repeat(32)), 0, -1, 7);
    let mut plans = fixture.backend.recipe.clone();
    plans.id = "fixture.statement-definitions".into();
    plans.selector = QUESTION.selector();
    let RecipeAdmission::Measured(receipt) = &mut plans.admission else { panic!() };
    receipt.recipe_id = plans.id.clone();
    receipt.selector = plans.selector.clone();
    receipt.scope = RecipeCostScope::NativeRead(
        LocalResourceReadScope::from_context(&fixture.backend.activity.source.activity_read_context().unwrap())
            .unwrap()
            .into(),
    );
    fixture.backend.additional_recipes.push(plans);
    fixture
}

/// The answer about query memory names the statements whose plans come next.
pub(in crate::collector::fleet::investigations::tests) async fn answered_memory() -> Runtime {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    answer_next(&mut runtime).await;
    runtime
}

/// Ask what the plan has, and let the answer reach its incident.
async fn answer_next(runtime: &mut Runtime) -> (DiagnosticFocus, DiagnosticEpisode) {
    assert!(runtime.enroll().await);
    let focus = runtime.fixture.journal.focused_intents().await.unwrap().remove(0).focus;
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: capture } = result.outcome else { panic!("{:?}", result.event) };
    runtime.finish(Outcome::FocusedComplete { result: capture.clone() }).await;
    let policies = runtime.policies();
    let analyzed = analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await;
    assert_eq!(analyzed.unwrap(), 1);
    runtime.reconcile().await;
    let mut revisions = runtime.revisions(&capture.capture).await;
    (focus, revisions.remove(0).episode)
}

#[tokio::test]
async fn the_answer_about_memory_asks_once_for_the_plans_of_its_statements() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    let (_, incident) = answer_next(&mut runtime).await;
    let Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::RequestMemory {
        observation,
        statements,
        ..
    }))) = &incident.report
    else {
        panic!("{:?}", incident.report)
    };
    assert_eq!(statements.len(), 1);
    assert!(incident.source_reads.get(QUESTION).unwrap().needs_work());

    let (focus, answered) = answer_next(&mut runtime).await;
    let DiagnosticFocus::SourceRead { focus } = focus else { panic!("{focus:?}") };
    let proof = MssqlPrerequisite::AnsweredStatements {
        observation: Box::new(observation.clone()),
        statements: statements.clone(),
    };
    assert_eq!((focus.question, &focus.prerequisite), (QUESTION, &SourceReadPrerequisite::Mssql(proof)));
    let SourceReadStageState::Answered { answer } = &answered.source_reads.get(QUESTION).unwrap().state else {
        panic!("{:?}", answered.source_reads)
    };
    let SourceReadAnswer::Mssql(MssqlAnswer::StatementDefinitions(answer)) = answer.as_ref() else { panic!() };
    assert_eq!((answer.plans().count(), &answer.statements[0].named), (1, &statements[0]));
    assert_eq!(answered.report, incident.report, "the plans stand beside the answer that named the statements");
    assert!(!runtime.enroll().await, "nobody asks for the same plans twice in one incident");
}
