use super::super::tests::{answer_with, kept, named, plan};
use super::*;
use crate::{plan_cache::definitions::FinishedRuns, source_read::named_statement::NamedStatement};
use culprit_model::{Counter, i18n::ReportText};

/// What the case says about each statement, with the numbers of the server.
fn words(held: u64, waited: u64, found: Option<MssqlStatementPlan>, state: SourceState) -> String {
    let (answer, rows) = answer_with(vec![named(0, held, waited)], found.into_iter().collect(), state);
    let rows: Vec<_> = rows.iter().map(|(receipt, plan)| (receipt, plan)).collect();
    let explanation = answer.explanation(&rows);
    let [(DerivedClaimKind::Observed, said)] = explanation.claims.as_slice() else { panic!("{explanation:?}") };
    said.render()
}

fn rendered(words: &[Message]) -> Vec<String> {
    words.iter().map(Message::render).collect()
}

/// A plan with as many sorts, the largest first.
fn needs(desired_kibibytes: Option<u64>, sorts: u32) -> ResourceNeed {
    let sort = |node| KeepingStep { node, name: "Sort".into(), rows: 5000.0, row_bytes: 1, tables: Vec::new() };
    ResourceNeed {
        desired_kibibytes,
        in_memory: (0..sorts).map(sort).collect(),
        in_tempdb: Vec::new(),
        fills: Vec::new(),
        compresses_into: None,
    }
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
                statement when Culprit asked for it, so nobody knows which of its steps needed that much.";
    assert_eq!(words(1024, 0, None, SourceState::Empty), gone);
    let mut without_body = plan(0, 0);
    without_body.plan.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert_eq!(words(1024, 0, Some(without_body), SourceState::Collected), gone);
    let unfinished = words(1024, 0, None, SourceState::Partial);
    assert!(unfinished.ends_with(
        "The read of the plans didn't finish, so nobody knows which step of this statement needed that much."
    ));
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
    let said = |need: &ResourceNeed| rendered(&memory::need(need)).join(" ");
    assert!(
        said(&needs(None, 0)).starts_with("The plan of this statement asks for no query memory. Another statement")
    );
    let unnamed = said(&needs(Some(2048), 0));
    assert!(unnamed.contains("asks for 2.0 MB of query memory, but names no sort"), "{unnamed}");
    let many = said(&needs(None, 5));
    assert!(many.contains("Sort (node 2)") && !many.contains("Sort (node 3)"), "{many}");
    assert!(many.ends_with("2 more steps have less to keep."), "{many}");
}

/// The amount in such a plan is 0, but the request holds memory. So "asks for no query memory" would be wrong.
#[test]
fn an_insert_into_a_table_stored_by_columns_says_what_its_plan_leaves_out() {
    let columns = "This statement inserts into dbo.facts, which is stored by columns. SQL Server reserves memory to \
                   compress the new rows, and the plan doesn't say how much.";
    let said = |sorts| {
        let need = ResourceNeed { compresses_into: Some("dbo.facts".into()), ..needs(Some(0), sorts) };
        rendered(&memory::need(&need))
    };
    assert_eq!(said(0), [columns]);
    let both = said(1);
    assert!(both[0].contains("Sort (node 0)") && both[1] == columns, "{both:?}");
}

#[test]
fn space_in_tempdb_is_explained_only_by_steps_that_use_this_kind_of_it() {
    let step =
        |node, name: &str| KeepingStep { node, name: name.into(), rows: 4e6, row_bytes: 200, tables: Vec::new() };
    let need = ResourceNeed {
        in_tempdb: vec![step(7, "Table Spool")],
        in_memory: vec![step(5, "Sort")],
        fills: vec!["#kept".into()],
        ..needs(Some(1024), 0)
    };
    let said = |named: &NamedStatement, need: &ResourceNeed| {
        let StatementShare::TemporarySpace(share) = &named.had else { panic!() };
        rendered(&tempdb::need(share, need))
    };
    let spool = "The plan of this statement keeps rows in tempdb for Table Spool (node 7), with about 4.0M expected rows \
                 of 200 B each.";
    let spill = "If their memory isn't enough, these steps go on in tempdb: Sort (node 5), with about 4.0M expected rows \
                 of 200 B each.";
    let fills = "This statement writes rows into #kept, and these rows are in tempdb.";
    assert_eq!(said(&kept(2, 1), &need), [spool, spill, fills]);
    assert_eq!(said(&kept(2, 0), &need), [spool, spill]);
    assert_eq!(said(&kept(0, 1), &need), [fills]);
    let unexplained = "The plan of this statement names no step that would explain this space in tempdb. An earlier \
                       statement of the same batch can have used it.";
    assert_eq!(said(&kept(2, 1), &needs(None, 0)), [unexplained]);
}

#[test]
fn the_case_names_who_kept_the_space_and_says_that_an_earlier_statement_can_have_used_it() {
    let (answer, rows) = answer_with(vec![kept(2, 0)], vec![plan(0, 0)], SourceState::Collected);
    let rows: Vec<_> = rows.iter().map(|(receipt, plan)| (receipt, plan)).collect();
    let explanation = answer.explanation(&rows);
    let [(DerivedClaimKind::Observed, said)] = explanation.claims.as_slice() else { panic!("{explanation:?}") };
    assert_eq!(
        said.render(),
        "One task of session 42 kept 2.0 GB of tempdb for sorts, hash joins, spools or other work of the server. If their \
         memory isn't enough, these steps go on in tempdb: Sort (node 0) over dbo.items, with about 120K expected rows of \
         411 B each."
    );
    let limits = rendered(&explanation.limitations);
    assert!(limits.iter().any(|limit| limit.contains("an earlier statement of the same batch")), "{limits:?}");
    let action = explanation.action.unwrap().render();
    assert!(action.starts_with("Look first at the step") && !action.contains("MAX_GRANT_PERCENT"), "{action}");
}

/// Five statements can need the same advice.
#[test]
fn an_advice_is_given_once() {
    let (answer, rows) =
        answer_with(vec![named(0, 1024, 0), named(40, 2048, 0)], vec![plan(0, 0), plan(1, 40)], SourceState::Collected);
    let rows: Vec<_> = rows.iter().map(|(receipt, plan)| (receipt, plan)).collect();
    let action = answer.explanation(&rows).action.unwrap().render();
    assert_eq!(action.matches("MAX_GRANT_PERCENT").count(), 1, "{action}");
}

/// Without the rows, a saved incident still says who had how much.
#[test]
fn the_history_of_an_incident_names_who_had_the_memory() {
    let (answer, _) = answer_with(vec![named(0, 1024, 0)], vec![plan(0, 0)], SourceState::Collected);
    let words: Vec<_> = answer.incident_history_words().map(|words| ReportText::from(words).to_string()).collect();
    assert_eq!(words, ["Session 56 had 1.0 MB of query memory reserved."]);
}
