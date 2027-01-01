use super::super::tests::{answer_with, kept, named, over, plan};
use super::*;
use crate::request_work::original::MssqlRunsMissing;
use crate::{
    plan_cache::{
        definitions::{FinishedRuns, LastRun},
        reads::statement_plans::fixture::PLAN,
    },
    source_read::named_statement::NamedStatement,
};
use culprit_model::{Counter, error::SourceRefusal, i18n::ReportText};
use culprit_mssql_portable::plan::ResourceNeed;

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
                statement when Culprit asked for it, so nobody knows its steps.";
    assert_eq!(words(1024, 0, None, SourceState::Empty), gone);
    let mut without_body = plan(0, 0);
    without_body.plan.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert_eq!(words(1024, 0, Some(without_body), SourceState::Collected), gone);
    let unfinished = words(1024, 0, None, SourceState::Partial);
    assert!(unfinished.ends_with("The read of the plans didn't finish, so nobody knows the steps of this statement."));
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
        last: None,
    });
    let said = words(1024, 0, Some(found), SourceState::Collected);
    let expected = "The 12 runs of this plan that had already ended reserved at most 480 MB and used at most 12.0 MB.";
    assert!(said.ends_with(expected), "{said}");
}

/// The plan is there, and only the numbers of its runs are missing. Without the reason, "it has counted none" would be wrong.
#[test]
fn finished_runs_that_nobody_got_are_named_beside_a_complete_plan() {
    let refusal = SourceRefusal::missing_right(crate::rights::FINISHED_RUNS.named);
    let late = "SQL Server didn't show the numbers of the finished runs of this plan within 1.0 s. The statement and its plan \
                are complete.";
    let hidden = "SQL Server doesn't show this login the numbers of the finished runs of this plan. The statement and its plan \
                  are complete.";
    for (missing, expected) in
        [(MssqlRunsMissing::NotInTime { limit_ms: 1_000 }, late), (MssqlRunsMissing::Refused { refusal }, hidden)]
    {
        let of_memory = MssqlStatementPlan { runs_missing: Some(missing.clone()), ..plan(0, 0) };
        let said = words(1024, 0, Some(of_memory), SourceState::Collected).replace('\u{2019}', "'");
        assert!(said.contains(expected), "{said}");
        let of_time =
            only_claim(&about_time(|plan| plan.runs_missing = Some(missing.clone()))).replace('\u{2019}', "'");
        assert!(of_time.contains(expected) && !of_time.contains("it has counted none"), "{of_time}");
        assert!(of_time.contains("Table Scan (node 1)"), "the plan is as good as with them: {of_time}");
    }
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

/// The plan with what the server expected each step to cost.
fn with_costs(plan: &str) -> String {
    plan.replace(r#"NodeId="0""#, r#"NodeId="0" EstimatedTotalSubtreeCost="10""#)
        .replace(r#"NodeId="1""#, r#"NodeId="1" EstimatedTotalSubtreeCost="8""#)
}

/// The case about a request that was gone, with this plan and the last run that the server counted.
fn about_time(change: impl FnOnce(&mut MssqlStatementPlan)) -> IncidentExplanation {
    let mut found = plan(0, 0);
    let DefinitionPayload::Available { text, .. } = &found.plan.payload else { panic!("the plan was read") };
    found.plan.payload = DefinitionPayload::for_native_display(with_costs(text));
    change(&mut found);
    let (answer, rows) = answer_with(vec![over()], vec![found], SourceState::Collected);
    let rows: Vec<_> = rows.iter().map(|(receipt, plan)| (receipt, plan)).collect();
    answer.explanation(&rows)
}

fn only_claim(case: &IncidentExplanation) -> String {
    let [(DerivedClaimKind::Observed, said)] = case.claims.as_slice() else { panic!("{case:?}") };
    said.render()
}

fn counted(began: &str) -> Option<FinishedRuns> {
    let last = LastRun {
        began_without_offset: began.into(),
        elapsed_us: Counter::new(14_000_000),
        cpu_us: Some(Counter::new(13_000_000)),
        logical_reads: Some(Counter::new(900)),
        reads: Some(Counter::new(1)),
        rows_returned: Some(Counter::new(1)),
    };
    let runs = Counter::new(1);
    Some(FinishedRuns { runs, most_reserved_kibibytes: None, most_used_kibibytes: None, last: Some(last) })
}

const OVER: &str = "The request of session 42 had run for 12.0 s and was at this statement. When Culprit looked closer, the \
                    request was no longer there.";

/// Nobody knows why it ended, so no word may say it.
#[test]
fn a_request_that_is_over_shows_where_the_server_expected_the_work_and_never_says_that_it_was_cancelled() {
    let case = about_time(|_| ());
    assert_eq!(
        only_claim(&case),
        format!(
            "{OVER} In the plan of this statement, the server expected the most work from Table Scan (node 1) on dbo.items, \
             80% of the expected cost and Sort (node 0), 20% of the expected cost. SQL Server counts a run only when it ends \
             by itself, and it has counted none with this plan since the request began. So this run didn't end by itself, or \
             the server has dropped its numbers."
        )
    );
    let limits = rendered(&case.limitations);
    assert!(limits.iter().any(|limit| limit.contains("only what the server expected")), "{limits:?}");
    assert!(limits.iter().any(|limit| limit.contains("an earlier statement of the same batch")), "{limits:?}");
    let action = case.action.as_ref().unwrap().render();
    assert!(action.starts_with("Look first at the step") && action.ends_with(&compare_plans().render()), "{action}");
    let everything = format!("{} {} {action}", only_claim(&case), limits.join(" ")).to_lowercase();
    for word in ["cancel", "timeout", "gave up", "aborted", "killed"] {
        assert!(!everything.contains(word), "{word}: {everything}");
    }
}

/// The decoder already hides the values of a plan. The words wouldn't show one either if it didn't.
#[test]
fn no_value_of_the_query_is_in_the_words_about_its_steps() {
    let raw = with_costs(PLAN);
    assert!(raw.contains("private-value"));
    let (words, _) = about_the_steps(&raw, &over().had).unwrap();
    let words = rendered(&words).join(" ");
    assert!(words.contains("Table Scan (node 1)") && !words.contains("private-value"), "{words}");
}

#[test]
fn the_numbers_of_a_run_are_shown_only_if_it_began_with_the_request() {
    let own = only_claim(&about_time(|plan| plan.finished_runs = counted("2020-01-01T10:00:00.0300000")));
    let numbers = "A run with this plan began together with this request and ended by itself. Its numbers: 14.0 s in total, \
                   13.0 s of CPU time, 900 pages read, 1 of them from disk and 1 row returned.";
    assert!(own.ends_with(numbers), "{own}");

    // Session 43 ran the same statement at the same time, and the server keeps the numbers of the run that began last.
    let other = only_claim(&about_time(|plan| plan.finished_runs = counted("2020-01-01T10:00:02.0000000")));
    assert!(other.ends_with("Its numbers can belong to another request, so they aren't shown."), "{other}");
    assert!(!other.contains("900"), "{other}");
}

/// The count of the runs went together with the plan, so its absence proves nothing.
#[test]
fn a_plan_that_is_gone_says_nothing_about_how_the_run_ended() {
    let gone = |plan: &mut MssqlStatementPlan| {
        plan.plan.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    };
    let case = about_time(gone);
    let expected = "The server had already removed the plan of this statement when Culprit asked for it, so nobody knows its \
                    steps.";
    assert_eq!(only_claim(&case), format!("{OVER} {expected}"));
    assert_eq!(case.action.unwrap().render(), compare_plans().render(), "Query Store can still have it");
}

#[test]
fn the_history_of_an_incident_names_the_request_that_is_over() {
    let (answer, _) = answer_with(vec![over()], vec![plan(0, 0)], SourceState::Collected);
    let words: Vec<_> = answer.incident_history_words().map(|words| ReportText::from(words).to_string()).collect();
    assert_eq!(words, [OVER]);
}
