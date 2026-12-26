use super::*;
use crate::activity::MssqlActivityPoint;
use crate::plan_cache::definitions::MssqlCachedDefinition;
use crate::test_support::{page_waits::reference, request_memory::context, type_schema, workers::request};
use culprit_mssql_portable::capture::MssqlQuestion;

type Prerequisite = MssqlPrerequisite<MssqlActivityPoint>;
type Rows = Vec<(DiagnosticEvidenceRef, MssqlCachedDefinition)>;

/// The statement that begins at this byte of the batch, compiled for the time given.
fn definition(start: u32, compiled: u8) -> MssqlCachedDefinition {
    let retained = type_schema::retained();
    let mut context = retained.context;
    context.identity.statement_start_bytes = start;
    context.identity.plan_generation = compiled.to_string();
    MssqlCachedDefinition {
        context,
        query_plan_hash: None,
        statement: retained.statement,
        estimated_plan: retained.batch_plan,
        module_parameters: None,
        current_type_schema: None,
        relational_input_proof: None,
    }
}

fn asked(starts: &[u32]) -> Prerequisite {
    let statements = starts.iter().map(|start| (&definition(*start, 1).context).into()).collect();
    MssqlPrerequisite::ObservedStatements { statements }
}

fn rows(definitions: &[MssqlCachedDefinition]) -> Rows {
    let original = reference(NativeRecordIdentity::Operational { source: "any".into(), key: "any".into() }, 0);
    let received = |(at, definition): (usize, &MssqlCachedDefinition)| {
        let key = definition.context.identity.key().unwrap();
        let native_key = NativeRecordIdentity::ObjectDefinition { source: STATEMENT_DEFINITIONS_SOURCE.into(), key };
        let stream = native_key.stream();
        let batch_id = culprit_protocol::batch_id(&original.capture.observation_id, stream).unwrap();
        let receipt =
            DiagnosticEvidenceRef { native_key, stream, batch_id, row_ordinal: at as u32, ..original.clone() };
        (receipt, definition.clone())
    };
    definitions.iter().enumerate().map(received).collect()
}

fn borrowed(
    rows: &[(DiagnosticEvidenceRef, MssqlCachedDefinition)],
) -> impl Iterator<Item = Result<(&DiagnosticEvidenceRef, &MssqlCachedDefinition)>> {
    rows.iter().map(|(receipt, definition)| Ok((receipt, definition)))
}

fn receipts(source_state: SourceState) -> SnapshotReceipts {
    let answered_at = "2020-01-01T08:02:00Z".to_owned();
    let any = NativeRecordIdentity::Operational { source: "any".into(), key: "any".into() };
    SnapshotReceipts {
        basis: reference(NativeRecordIdentity::Activity(request::<MssqlActivityPoint>("50").key), 0),
        basis_context: context(),
        result: reference(any, 0).capture_ref(),
        result_context: NativeReadContext {
            observed_from: answered_at.clone(),
            observed_until: answered_at,
            ..context()
        },
        source_state,
    }
}

fn answered(asked: &Prerequisite, rows: &Rows, state: SourceState) -> Result<StatementDefinitionsAnswer> {
    StatementDefinitionsAnswer::from_definitions(receipts(state), asked, borrowed(rows))
}

#[test]
fn every_statement_of_the_question_is_in_the_answer_with_all_its_plans_or_without_any() {
    let question = asked(&[0, 40, 80]);
    let rows = rows(&[definition(80, 1), definition(0, 1), definition(80, 2)]);
    let answer = answered(&question, &rows, SourceState::Collected).unwrap();
    let found = answer.statements.iter().map(|statement| {
        let ordinals = statement.definitions.iter().map(|definition| definition.row_ordinal).collect::<Vec<_>>();
        (statement.locator.statement_start_bytes, ordinals)
    });
    // The one in the middle isn't in the cache any more.
    assert_eq!(found.collect::<Vec<_>>(), [(0, vec![1]), (40, vec![]), (80, vec![0, 2])]);
    assert_eq!(answer.references().count(), 4);
    assert!(answer.matches_prerequisite(&question));
    assert!(!answer.matches_prerequisite(&asked(&[0, 40])) && !answer.matches_prerequisite(&asked(&[80, 40, 0])));
    let gone = answered(&question, &Vec::new(), SourceState::Empty).unwrap();
    assert_eq!(gone.definitions().count(), 0);
}

#[test]
fn a_statement_that_nobody_asked_for_and_a_state_that_contradicts_the_rows_are_refused() {
    let question = asked(&[0]);
    let own = rows(&[definition(0, 1)]);
    assert!(answered(&question, &own, SourceState::Collected).is_ok());
    assert!(answered(&question, &own, SourceState::Partial).is_ok());
    assert!(answered(&question, &rows(&[definition(40, 1)]), SourceState::Collected).is_err());
    assert!(answered(&question, &own, SourceState::Empty).is_err());
    assert!(answered(&question, &Vec::new(), SourceState::Collected).is_err());
    assert!(answered(&MssqlPrerequisite::ObservedWorkerQueue, &own, SourceState::Collected).is_err());
    // The receipt names another statement than the row that it came with.
    let mut swapped = rows(&[definition(0, 1), definition(0, 2)]);
    swapped[0].0.native_key = swapped[1].0.native_key.clone();
    assert!(answered(&question, &swapped, SourceState::Collected).is_err());
}

#[test]
fn a_saved_answer_agrees_with_every_definition_that_can_still_be_read() {
    let all = rows(&[definition(0, 1), definition(40, 1)]);
    let answer = answered(&asked(&[0, 40]), &all, SourceState::Collected).unwrap();
    let verify = |complete, kept: &[(DiagnosticEvidenceRef, MssqlCachedDefinition)]| {
        answer.verify_selection(complete, borrowed(kept)).is_ok()
    };
    assert!(verify(true, &all) && !verify(true, &all[..1]));
    assert!(verify(false, &all) && verify(false, &all[1..]) && verify(false, &[]));
    let mut other = rows(&[definition(0, 2)]);
    other[0].0.row_ordinal = 7;
    assert!(!verify(false, &other), "a plan that the answer doesn't know");
}

#[test]
fn a_question_names_one_to_sixteen_different_statements() {
    let named = |count: u32| -> Vec<CachedStatementLocator> {
        (0..count).map(|at| (&definition(at * 2, 1).context).into()).collect()
    };
    assert!(!admits_selection(&named(0)) && admits_selection(&named(1)));
    assert!(admits_selection(&named(16)) && !admits_selection(&named(17)));
    let mut twice = named(2);
    twice[1] = CachedStatementLocator {
        sql_handle: twice[0].sql_handle.for_the_server().unwrap().to_uppercase().replace("0X", "0x").into(),
        ..twice[0].clone()
    };
    assert!(!admits_selection(&twice));
    let mut unknown = named(1);
    unknown[0].plan_handle = "0x00".into();
    assert!(!admits_selection(&unknown));
}

/// The incident can begin with a poll or with the runtime counters, never with a definition.
#[test]
fn a_question_follows_a_poll_or_the_counters() {
    let question = asked(&[0]);
    let target = context().target;
    let poll = receipts(SourceState::Empty).basis;
    let counters = reference(NativeRecordIdentity::Operational { source: "any".into(), key: "any".into() }, 0);
    assert!(question.accepts_basis(&poll, &target) && question.accepts_basis(&counters, &target));
    assert!(!question.accepts_basis(&rows(&[definition(0, 1)])[0].0, &target));
    assert!(question.is_valid_for(MssqlQuestion::StatementDefinitions));
    assert!(!question.is_valid_for(MssqlQuestion::RelationalInputContext));
    assert!(!asked(&[]).is_valid_for(MssqlQuestion::StatementDefinitions));
}
