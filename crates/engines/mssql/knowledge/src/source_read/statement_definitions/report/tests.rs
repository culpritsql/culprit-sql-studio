use super::super::tests::{answer_with, named, plan};
use super::*;
use culprit_model::i18n::ReportText;

/// What the case says about each statement, with the numbers of the server.
fn words(held: u64, waited: u64, found: Option<MssqlStatementPlan>, state: SourceState) -> String {
    let (answer, rows) = answer_with(vec![named(0, held, waited)], found.into_iter().collect(), state);
    let rows: Vec<_> = rows.iter().map(|(receipt, plan)| (receipt, plan)).collect();
    let explanation = answer.explanation(&rows);
    let [(DerivedClaimKind::Observed, said)] = explanation.claims.as_slice() else { panic!("{explanation:?}") };
    said.render()
}

#[test]
fn the_case_names_who_had_the_memory_and_the_sort_that_asked_for_it() {
    let said = words(296 * 1024, 0, Some(plan(0, 0)), SourceState::Collected);
    assert_eq!(
        said,
        "Session 56 had 296 MB of query memory reserved. The plan of this statement asks for memory for Sort (node 0) \
         over dbo.items, with about 120K expected rows of 411 B each."
    );
    let waited = words(0, 64 * 1024, Some(plan(0, 0)), SourceState::Collected);
    assert!(waited.starts_with("Session 60 waited for 64.0 MB of query memory. The plan"), "{waited}");
    let both = words(296 * 1024, 64 * 1024, Some(plan(0, 0)), SourceState::Collected);
    assert!(both.contains("Session 60 waited for 64.0 MB more with the same statement."), "{both}");
}

/// Nobody has measured a row of the plan, so no sentence may judge the estimate.
#[test]
fn an_expected_number_of_rows_is_never_called_wrong() {
    let (answer, rows) = answer_with(vec![named(0, 1024, 0)], vec![plan(0, 0)], SourceState::Collected);
    let rows: Vec<_> = rows.iter().map(|(receipt, plan)| (receipt, plan)).collect();
    let explanation = answer.explanation(&rows);
    let limits: Vec<_> = explanation.limitations.iter().map(Message::render).collect();
    assert_eq!(
        limits,
        ["The rows are what the server expected when it made the plan. Nobody has counted the real ones."]
    );
    let said = explanation.claims.iter().map(|(_, claim)| claim.render()).collect::<String>().to_lowercase();
    assert!(said.contains("expected rows"));
    for judgement in ["wrong", "misestimate", "overestimate", "underestimate", "too many", "too few"] {
        assert!(!said.contains(judgement), "{judgement}: {said}");
    }
}

#[test]
fn a_plan_that_has_left_the_cache_takes_nothing_back() {
    let gone = "Session 56 had 1.0 MB of query memory reserved. The server had already removed the plan of this \
                statement when Culprit asked for it, so nobody knows which step of it needs memory.";
    assert_eq!(words(1024, 0, None, SourceState::Empty), gone);
    let mut without_body = plan(0, 0);
    without_body.plan.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert_eq!(words(1024, 0, Some(without_body), SourceState::Collected), gone);
    let unfinished = words(1024, 0, None, SourceState::Partial);
    assert!(
        unfinished.ends_with(
            "The read of the plans didn't finish, so nobody knows which step of this statement needs memory."
        )
    );
    let mut large = plan(0, 0);
    large.plan.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
    let large = words(1024, 0, Some(large), SourceState::Collected);
    assert!(large.ends_with("The plan of this statement isn't here: larger than the capture limit."), "{large}");
}

#[test]
fn the_runs_that_have_ended_say_what_they_used() {
    let mut found = plan(0, 0);
    found.finished_runs = Some(FinishedRuns {
        runs: Counter::new(12),
        most_reserved_kibibytes: Some(Counter::new(480 * 1024)),
        most_used_kibibytes: Some(Counter::new(12 * 1024)),
    });
    let said = words(1024, 0, Some(found), SourceState::Collected);
    let expected = "The 12 runs of this plan that had already ended reserved at most 480 MB and used at most 12.0 MB.";
    assert!(said.ends_with(expected), "{said}");
}

#[test]
fn a_plan_without_a_sort_doesnt_explain_the_memory() {
    let step =
        |node, bytes: f64| KeepingStep { node, name: "Sort".into(), rows: bytes, row_bytes: 1, tables: Vec::new() };
    let said = |need: &ResourceNeed| super::need(need).iter().map(Message::render).collect::<Vec<_>>().join(" ");
    let need = |desired_kibibytes, steps| ResourceNeed { desired_kibibytes, steps, compresses_into: None };
    let none = need(None, Vec::new());
    assert!(said(&none).starts_with("The plan of this statement asks for no query memory. Another statement"));
    let unnamed = need(Some(2048), Vec::new());
    assert!(said(&unnamed).contains("asks for 2.0 MB of query memory, but names no sort"), "{}", said(&unnamed));
    let many = need(None, (0..5).map(|at| step(at, 5000.0)).collect());
    let many = said(&many);
    assert!(many.contains("Sort (node 2)") && !many.contains("Sort (node 3)"), "{many}");
    assert!(many.ends_with("2 more steps have less to keep."), "{many}");
}

/// The amount in such a plan is 0, but the request holds memory. So "asks for no query memory" would be wrong.
#[test]
fn an_insert_into_a_table_stored_by_columns_says_what_its_plan_leaves_out() {
    let columns = "This statement inserts into dbo.facts, which is stored by columns. SQL Server reserves memory to \
                   compress the new rows, and the plan doesn't say how much.";
    let said = |steps| {
        let need = ResourceNeed { desired_kibibytes: Some(0), steps, compresses_into: Some("dbo.facts".into()) };
        super::need(&need).iter().map(Message::render).collect::<Vec<_>>()
    };
    assert_eq!(said(Vec::new()), [columns]);
    let sort = KeepingStep { node: 1, name: "Sort".into(), rows: 10.0, row_bytes: 1, tables: Vec::new() };
    let both = said(vec![sort]);
    assert!(both[0].contains("Sort (node 1)") && both[1] == columns, "{both:?}");
}

/// Without the rows, a saved incident still says who had how much.
#[test]
fn the_history_of_an_incident_names_who_had_the_memory() {
    let (answer, _) = answer_with(vec![named(0, 1024, 0)], vec![plan(0, 0)], SourceState::Collected);
    let words: Vec<_> = answer.incident_history_words().map(|words| ReportText::from(words).to_string()).collect();
    assert_eq!(words, ["Session 56 had 1.0 MB of query memory reserved."]);
}
