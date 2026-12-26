use super::*;
use crate::activity::MssqlActivityPoint;
use crate::plan_cache::{definitions::MssqlStatementPlan, reads::statement_plans::fixture};
use crate::test_support::{page_waits::reference, request_memory::context, workers::request};
use culprit_mssql_portable::capture::MssqlQuestion;

type Prerequisite = MssqlPrerequisite<MssqlActivityPoint>;
type Rows = Vec<(DiagnosticEvidenceRef, MssqlStatementPlan)>;

/// The statement that begins at this byte of the batch.
fn statement(start: u32) -> CachedStatementLocator {
    let handle = |byte: u8| crate::row::hex(&[byte; 32]).into();
    CachedStatementLocator {
        database_id: 7,
        plan_handle: handle(1),
        sql_handle: handle(2),
        statement_start_bytes: start,
        statement_end_bytes: -1,
    }
}

fn asked(starts: &[u32]) -> Prerequisite {
    MssqlPrerequisite::ObservedStatements { statements: starts.iter().copied().map(statement).collect() }
}

/// What the server answers about the statement in this place of the question.
fn plan(place: u32, start: u32) -> MssqlStatementPlan {
    MssqlStatementPlan { place, locator: statement(start), ..fixture::plan() }
}

fn rows(plans: &[MssqlStatementPlan]) -> Rows {
    let original = reference(NativeRecordIdentity::Operational { source: "any".into(), key: "any".into() }, 0);
    let received = |(at, plan): (usize, &MssqlStatementPlan)| {
        let key = plan.key().unwrap();
        let native_key = NativeRecordIdentity::ObjectDefinition { source: STATEMENT_DEFINITIONS_SOURCE.into(), key };
        let stream = native_key.stream();
        let batch_id = culprit_protocol::batch_id(&original.capture.observation_id, stream).unwrap();
        let receipt =
            DiagnosticEvidenceRef { native_key, stream, batch_id, row_ordinal: at as u32, ..original.clone() };
        (receipt, plan.clone())
    };
    plans.iter().enumerate().map(received).collect()
}

fn borrowed(
    rows: &[(DiagnosticEvidenceRef, MssqlStatementPlan)],
) -> impl Iterator<Item = (&DiagnosticEvidenceRef, &MssqlStatementPlan)> {
    rows.iter().map(|(receipt, plan)| (receipt, plan))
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
    StatementDefinitionsAnswer::from_plans(receipts(state), asked, borrowed(rows))
}

#[test]
fn every_statement_of_the_question_is_in_the_answer_with_its_plan_or_without() {
    let question = asked(&[0, 40, 80]);
    let answer = answered(&question, &rows(&[plan(2, 80), plan(0, 0)]), SourceState::Collected).unwrap();
    let found = answer.statements.iter().map(|statement| {
        (statement.locator.statement_start_bytes, statement.plan.as_ref().map(|plan| plan.row_ordinal))
    });
    // The server has removed the plan of the one in the middle.
    assert_eq!(found.collect::<Vec<_>>(), [(0, Some(1)), (40, None), (80, Some(0))]);
    assert_eq!(answer.references().count(), 3);
    assert!(answer.matches_prerequisite(&question));
    assert!(!answer.matches_prerequisite(&asked(&[0, 40])) && !answer.matches_prerequisite(&asked(&[80, 40, 0])));
    let gone = answered(&question, &Vec::new(), SourceState::Empty).unwrap();
    assert_eq!(gone.plans().count(), 0);
}

#[test]
fn a_statement_that_nobody_asked_for_and_a_state_that_contradicts_the_rows_are_refused() {
    let question = asked(&[0]);
    let own = rows(&[plan(0, 0)]);
    assert!(answered(&question, &own, SourceState::Collected).is_ok());
    assert!(answered(&question, &own, SourceState::Partial).is_ok());
    for (why, other) in [("another statement", plan(0, 40)), ("a place that the question doesn't have", plan(1, 0))] {
        assert!(answered(&question, &rows(&[other]), SourceState::Collected).is_err(), "{why}");
    }
    assert!(answered(&question, &rows(&[plan(0, 0), plan(0, 0)]), SourceState::Collected).is_err(), "twice");
    assert!(answered(&question, &own, SourceState::Empty).is_err());
    assert!(answered(&question, &Vec::new(), SourceState::Collected).is_err());
    assert!(answered(&MssqlPrerequisite::ObservedWorkerQueue, &own, SourceState::Collected).is_err());
    // The receipt names another statement than the row that it came with.
    let mut swapped = rows(&[plan(0, 0), plan(1, 40)]);
    swapped[0].0.native_key = swapped[1].0.native_key.clone();
    assert!(answered(&asked(&[0, 40]), &swapped, SourceState::Collected).is_err());
}

#[test]
fn a_saved_answer_agrees_with_every_plan_that_can_still_be_read() {
    let all = rows(&[plan(0, 0), plan(1, 40)]);
    let answer = answered(&asked(&[0, 40]), &all, SourceState::Collected).unwrap();
    let verify = |complete, kept: &[(DiagnosticEvidenceRef, MssqlStatementPlan)]| {
        answer.verify_selection(complete, borrowed(kept)).is_ok()
    };
    assert!(verify(true, &all) && !verify(true, &all[..1]));
    assert!(verify(false, &all) && verify(false, &all[1..]) && verify(false, &[]));
    let mut other = rows(&[plan(0, 0)]);
    other[0].0.row_ordinal = 7;
    assert!(!verify(false, &other), "a row that the answer doesn't know");
}

#[test]
fn a_question_names_one_to_sixteen_different_statements() {
    let named = |count: u32| -> Vec<CachedStatementLocator> { (0..count).map(|at| statement(at * 2)).collect() };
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

/// The incident can begin with a poll or with the runtime counters, never with a plan.
#[test]
fn a_question_follows_a_poll_or_the_counters() {
    let question = asked(&[0]);
    let target = context().target;
    let poll = receipts(SourceState::Empty).basis;
    let counters = reference(NativeRecordIdentity::Operational { source: "any".into(), key: "any".into() }, 0);
    assert!(question.accepts_basis(&poll, &target) && question.accepts_basis(&counters, &target));
    assert!(!question.accepts_basis(&rows(&[plan(0, 0)])[0].0, &target));
    assert!(question.is_valid_for(MssqlQuestion::StatementDefinitions));
    assert!(!question.is_valid_for(MssqlQuestion::RelationalInputContext));
    assert!(!asked(&[]).is_valid_for(MssqlQuestion::StatementDefinitions));
}
