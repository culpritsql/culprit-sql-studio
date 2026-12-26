use super::*;
use crate::activity::MssqlActivityPoint;
use crate::plan_cache::{definitions::MssqlStatementPlan, reads::statement_plans::fixture};
use crate::source_read::named_statement::{EndedRun, MemoryRequests, StatementShare, fixture::asked_after_answer};
use crate::test_support::{
    page_waits::reference, request_memory::context, statement::locator as statement, task_space::keeping,
    workers::request,
};
use culprit_model::Counter;
use culprit_mssql_portable::capture::MssqlQuestion;

type Prerequisite = MssqlPrerequisite<MssqlActivityPoint>;
type Rows = Vec<(DiagnosticEvidenceRef, MssqlStatementPlan)>;

/// `kibibytes` that session 56 had reserved, and what session 60 with the same statement waited for.
pub(super) fn named(start: u32, held: u64, waited: u64) -> NamedStatement {
    let share = |session: &str, kibibytes: u64| {
        let mut requests = MemoryRequests::NONE;
        if kibibytes > 0 {
            requests.add(&request::<MssqlActivityPoint>(session).key, Some(Counter::new(kibibytes)));
        }
        requests
    };
    let had = StatementShare::QueryMemory { holding: share("56", held), waiting: share("60", waited) };
    NamedStatement { locator: statement(start), had }
}

/// `internal` and `user` gibibytes that a task of session 42 kept in tempdb.
pub(super) fn kept(internal: u64, user: u64) -> NamedStatement {
    NamedStatement::of_task::<MssqlActivityPoint>(&keeping(user, internal)).unwrap()
}

/// Session 42 had run for 12 s when the poll saw it at this statement, and then it was gone.
pub(super) fn over() -> NamedStatement {
    let mut request = request::<MssqlActivityPoint>("42").key;
    request.request.as_mut().unwrap().generation = "2020-01-01T10:00:00.0000000".into();
    let had = StatementShare::Time(EndedRun { request, ran_for_ms: Counter::new(12_000) });
    NamedStatement { locator: statement(0), had }
}

fn asked(starts: &[u32]) -> Prerequisite {
    asked_after_answer(starts.iter().map(|start| named(*start, 1024, 0)).collect())
}

/// What the server answers about the statement in this place of the question.
pub(super) fn plan(place: u32, start: u32) -> MssqlStatementPlan {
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

/// The answer about these statements, with its rows.
pub(super) fn answer_with(
    statements: Vec<NamedStatement>,
    plans: Vec<MssqlStatementPlan>,
    state: SourceState,
) -> (StatementDefinitionsAnswer, Rows) {
    let rows = rows(&plans);
    let question = match statements.as_slice() {
        [NamedStatement { had: StatementShare::TemporarySpace(_), .. }] => {
            Prerequisite::ObservedAllocation { statement: Box::new(statements[0].clone()) }
        }
        _ => asked_after_answer(statements),
    };
    let answer = answered(&question, &rows, state).unwrap();
    (answer, rows)
}

#[test]
fn every_statement_of_the_question_is_in_the_answer_with_its_plan_or_without() {
    let question = asked(&[0, 40, 80]);
    let answer = answered(&question, &rows(&[plan(2, 80), plan(0, 0)]), SourceState::Collected).unwrap();
    let found = answer.statements.iter().map(|statement| {
        (statement.named.locator.statement_start_bytes, statement.plan.as_ref().map(|plan| plan.row_ordinal))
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
fn a_question_names_one_to_five_different_statements() {
    let admits = |statements: &[CachedStatementLocator]| admits_selection(statements.iter());
    let named = |count: u32| -> Vec<CachedStatementLocator> { (0..count).map(|at| statement(at * 2)).collect() };
    assert!(!admits(&named(0)) && admits(&named(1)));
    assert!(admits(&named(5)) && !admits(&named(6)));
    let mut twice = named(2);
    twice[1] = CachedStatementLocator {
        sql_handle: twice[0].sql_handle.for_the_server().unwrap().to_uppercase().replace("0X", "0x").into(),
        ..twice[0].clone()
    };
    assert!(!admits(&twice));
    let mut unknown = named(1);
    unknown[0].plan_handle = "0x00".into();
    assert!(!admits(&unknown));
}

#[test]
fn a_question_about_a_statement_says_who_had_what() {
    let askable = |statements: &[NamedStatement]| NamedStatement::are_askable(statements);
    assert!(askable(&[named(0, 1024, 0)]) && askable(&[named(0, 0, 1024)]) && askable(&[named(0, 1024, 1024)]));
    assert!(!askable(&[named(0, 0, 0)]), "nobody had any of it");
    assert!(!askable(&[named(0, 1024, 0), named(0, 0, 1024)]), "one statement twice");
}

/// An incident about query memory begins with the poll that saw the request wait. Its answer names the statements.
#[test]
fn a_question_about_query_memory_belongs_to_the_poll_and_not_to_counters_or_the_answer_that_names_the_statements() {
    let question = asked(&[0]);
    let target = context().target;
    let poll = receipts(SourceState::Empty).basis;
    let counters = reference(NativeRecordIdentity::Operational { source: "any".into(), key: "any".into() }, 0);
    assert!(question.accepts_basis(&poll, &target) && !question.accepts_basis(&counters, &target));
    assert!(!question.accepts_basis(question.observation().unwrap(), &target));
    assert!(!question.accepts_basis(&rows(&[plan(0, 0)])[0].0, &target));
    assert!(question.is_valid_for(MssqlQuestion::StatementDefinitions));
    assert!(!question.is_valid_for(MssqlQuestion::RelationalInputContext));
    assert!(!asked(&[]).is_valid_for(MssqlQuestion::StatementDefinitions));
}
