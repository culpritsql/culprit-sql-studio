use super::fixture::{locator, plan, row};
use super::*;
use crate::row::{Val, replace};
use culprit_model::Counter;

const LIMITS: Limits = Limits { sql: 4_096, plan: 8_192 };

fn read(changes: &[(&str, Val)]) -> Result<MssqlStatementPlan> {
    decode(&replace(&row(0), changes), &[locator()], &LIMITS, crate::test_support::engine())
}

#[test]
fn a_statement_in_its_first_run_has_a_plan_and_no_finished_run() {
    let found = plan();
    assert!(found.plan.payload.is_available() && found.statement.payload.is_available());
    assert_eq!(found.finished_runs, None);
    let runs = [("runs", Val::Int(3)), ("most_reserved_kb", Val::Int(4_096)), ("most_used_kb", Val::Int(512))];
    let finished = read(&runs).unwrap().finished_runs.unwrap();
    assert_eq!(finished.last, None);
    assert_eq!((finished.runs, finished.most_reserved_kibibytes), (Counter::new(3), Some(Counter::new(4_096))));
    assert_eq!(finished.most_used_kibibytes, Some(Counter::new(512)));
    assert!(read(&[("runs", Val::Int(0))]).is_err(), "the server counts only finished runs");
}

#[test]
fn the_last_run_that_ended_keeps_its_time_and_its_work() {
    let ended = [
        ("runs", Val::Int(3)),
        ("last_began", Val::Text("2020-01-01T09:00:00.4866667".into())),
        ("last_elapsed_us", Val::Int(99_526_000)),
        ("last_cpu_us", Val::Int(99_335_000)),
        ("last_logical_reads", Val::Int(1_012_497)),
        ("last_reads", Val::Int(12)),
        ("last_rows", Val::Null),
    ];
    let last = read(&ended).unwrap().finished_runs.unwrap().last.unwrap();
    let expected = LastRun {
        began_without_offset: "2020-01-01T09:00:00.4866667".into(),
        elapsed_us: Counter::new(99_526_000),
        cpu_us: Some(Counter::new(99_335_000)),
        logical_reads: Some(Counter::new(1_012_497)),
        reads: Some(Counter::new(12)),
        rows_returned: None,
    };
    assert_eq!(last, expected);
    for (column, value) in [("last_elapsed_us", Val::Null), ("last_began", Val::Text("yesterday".into()))] {
        assert!(read(&[&[(column, value)], ended.as_slice()].concat()).is_err(), "{column}");
    }
}

/// The plan and the text have the values of the query, and nobody may read them.
#[test]
fn no_value_of_the_query_leaves_the_decoder() {
    assert!(fixture::SQL.contains("private-value") && fixture::PLAN.matches("private-value").count() == 3);
    let kept = serde_json::to_string(&plan()).unwrap();
    assert!(!kept.contains("private-value"), "{kept}");
    // What the question is about stays.
    assert!(kept.contains("MemoryFractions") && kept.contains("120000"));
}

#[test]
fn a_row_belongs_to_one_statement_of_the_question() {
    let other = CachedStatementLocator { statement_start_bytes: 40, ..locator() };
    let asked = [locator(), other.clone()];
    let of = |place| decode(&row(place), &asked, &LIMITS, crate::test_support::engine());
    assert_eq!(of(1).unwrap().locator, other);
    assert_ne!(of(0).unwrap().key().unwrap(), of(1).unwrap().key().unwrap());
    assert!(of(2).is_err() && of(-1).is_err());
}

#[test]
fn a_text_that_is_too_long_or_being_changed_is_missing_with_its_reason() {
    let reasons = |changes: &[(&str, Val)]| {
        let found = read(changes).unwrap();
        [found.statement.payload, found.plan.payload].map(|payload| match payload {
            DefinitionPayload::Unavailable { reason } => Some(reason),
            DefinitionPayload::Available { .. } => None,
        })
    };
    let too_long = [("plan_bytes", Val::Int(LIMITS.plan as i64 + 2)), ("query_plan", Val::Null)];
    assert_eq!(reasons(&too_long), [None, Some(PayloadUnavailable::Oversized)]);
    let changing = Some(PayloadUnavailable::BeingChanged);
    assert_eq!(reasons(&[("plan_changing", Val::Int(1))]), [None, changing]);
    assert_eq!(reasons(&[("text_changing", Val::Int(1))]), [changing, changing]);
}

/// The incident can be a queue for query memory, and a sort or a hash join would wait in it.
#[test]
fn the_question_takes_its_time_and_memory_once() {
    let sql = sql(&LIMITS);
    assert_eq!(sql.matches("sys.dm_exec_query_stats").count(), 1, "one way through the counters for all statements");
    let of_the_question = &sql[sql.find("DECLARE @finished").unwrap()..];
    assert_eq!(of_the_question.matches("OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)").count(), 2);
    for sorts in ["ORDER BY", "GROUP BY", "DISTINCT", "OVER("] {
        assert!(!of_the_question.contains(sorts), "{sorts}");
    }
    assert!(sql.starts_with("DECLARE /* culprit */ @culprit_cache_updateability"));
    assert!(sql.contains("plan_of.database_id=DB_ID() AND plan_of.sql_handle=b.sql_handle"));
}
