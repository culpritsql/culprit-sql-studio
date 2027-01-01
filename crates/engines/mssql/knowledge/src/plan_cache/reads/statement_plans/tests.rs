use super::fixture::{locator, plan, ran, row, runs};
use super::*;
use crate::rights;
use crate::row::{Val, replace};
use crate::session::scripted::{self, FakeRead, Pinned};
use culprit_model::{Counter, ErrorCode, error::SourceRefusal};
use culprit_protocol::CollectionStop;

const LIMITS: Limits = Limits { sql: 4_096, plan: 8_192 };

fn read(changes: &[(&str, Val)]) -> Result<MssqlStatementPlan> {
    decode(&replace(&row(0), changes), &[locator()], &LIMITS, crate::test_support::engine(), &runs(&[]))
}

fn finished(changes: &[(&str, Val)]) -> Result<FinishedRuns> {
    finished_runs(&replace(&ran(0), changes), 1).map(|(_, found)| found)
}

#[test]
fn a_statement_in_its_first_run_has_a_plan_and_no_finished_run() {
    let found = plan();
    assert!(found.plan.payload.is_available() && found.statement.payload.is_available());
    assert_eq!((found.finished_runs, found.runs_missing), (None, None));
    let of_three = finished(&[("last_began", Val::Null)]).unwrap();
    assert_eq!(of_three.last, None);
    assert_eq!((of_three.runs, of_three.most_reserved_kibibytes), (Counter::new(3), Some(Counter::new(4_096))));
    assert_eq!(of_three.most_used_kibibytes, Some(Counter::new(512)));
    assert!(finished(&[("runs", Val::Int(0))]).is_err(), "the server counts only finished runs");
    assert!(finished(&[("ran_at_place", Val::Int(1))]).is_err(), "nobody asked about a second statement");
}

#[test]
fn the_last_run_that_ended_keeps_its_time_and_its_work() {
    let ended = [
        ("last_began", Val::Text("2020-01-01T09:00:00.4866667".into())),
        ("last_elapsed_us", Val::Int(99_526_000)),
        ("last_cpu_us", Val::Int(99_335_000)),
        ("last_logical_reads", Val::Int(1_012_497)),
        ("last_reads", Val::Int(12)),
        ("last_rows", Val::Null),
    ];
    let last = finished(&ended).unwrap().last.unwrap();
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
        assert!(finished(&[&[(column, value)], ended.as_slice()].concat()).is_err(), "{column}");
    }
}

#[tokio::test]
async fn each_statement_gets_the_runs_of_its_own_place() {
    let other = CachedStatementLocator { statement_start_bytes: 40, ..locator() };
    let asked = [locator(), other];
    let mut reader = FakeRead::new(vec![Ok(vec![ran(1)])]);
    let runs = read_runs(&mut reader, &asked, Duration::from_secs(1)).await.unwrap();
    let of = |place| decode(&row(place), &asked, &LIMITS, crate::test_support::engine(), &runs).unwrap();
    assert_eq!([of(0), of(1)].map(|found| found.finished_runs.map(|finished| finished.runs.get())), [None, Some(3)]);
    let mut twice = FakeRead::new(vec![Ok(vec![ran(1), ran(1)])]);
    assert!(read_runs(&mut twice, &asked, Duration::from_secs(1)).await.is_err(), "one row for each statement");
}

/// The view with the finished runs can take longer than all the rest.
#[tokio::test]
async fn finished_runs_that_nobody_gets_leave_the_text_and_the_plan_complete() {
    let refusal = SourceRefusal::missing_right(rights::FINISHED_RUNS.named);
    let refused = scripted::refusal(ErrorCode::PermissionDenied, 300);
    for (error, reason) in [
        (refused, MssqlRunsMissing::Refused { refusal }),
        (ReadError::Stopped(CollectionStop::TimedOut), MssqlRunsMissing::NotInTime { limit_ms: 1_000 }),
    ] {
        let mut reader = FakeRead::new(vec![Err(error)]).with_binding(Pinned);
        let runs = read_runs(&mut reader, &[locator()], Duration::from_secs(1)).await.unwrap();
        let found = decode(&row(0), &[locator()], &LIMITS, crate::test_support::engine(), &runs).unwrap();
        assert!(found.statement.payload.is_available() && found.plan.payload.is_available());
        assert_eq!((&found.finished_runs, &found.runs_missing), (&None, &Some(reason)));
        let both = MssqlStatementPlan { finished_runs: Some(finished(&[]).unwrap()), ..found };
        assert!(!both.is_valid(), "somebody knows the runs, or nobody does");
    }
    let mut broken = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::Cancelled))]);
    assert!(read_runs(&mut broken, &[locator()], Duration::from_secs(1)).await.is_err());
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
    let of = |place| decode(&row(place), &asked, &LIMITS, crate::test_support::engine(), &runs(&[]));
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
    let (runs, texts) = (runs_sql(), sql(&LIMITS));
    assert_eq!(runs.matches("sys.dm_exec_query_stats").count(), 1, "one way through the counters for all statements");
    assert_eq!(runs.matches("OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)").count(), 2);
    let of_the_texts = &texts[texts.find("SELECT /* culprit */ b.ordinal AS place").unwrap()..];
    assert_eq!(of_the_texts.matches("OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)").count(), 1);
    for sorts in ["ORDER BY", "GROUP BY", "DISTINCT", "OVER("] {
        assert!(!runs.contains(sorts) && !of_the_texts.contains(sorts), "{sorts}");
    }
    assert!(runs.starts_with("DECLARE /* culprit */ @wanted"));
    assert!(texts.starts_with("DECLARE /* culprit */ @culprit_cache_updateability"));
    // A handle alone can belong to the same text in another database.
    assert!(texts.contains("plan_of.database_id=CONVERT(int,SUBSTRING(@P2,"));
    assert!(texts.contains(" AND plan_of.sql_handle=b.sql_handle"));
}

/// A question about a whole server names statements of several databases.
#[test]
fn the_statement_finds_the_database_of_each_place() {
    let last = CachedStatementLocator { database_id: 32_767, ..locator() };
    let asked = parameters(&[locator(), last]).unwrap();
    assert_eq!(asked[1], SqlParameter::Text("0000732767".into()));
    assert!(sql(&LIMITS).contains("plan_of.database_id=CONVERT(int,SUBSTRING(@P2,5*b.ordinal+1,5))"));
}
