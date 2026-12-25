use super::*;
use crate::{
    query_store::reads::{compilation::CompilationLayout, fixture::compilation_row},
    row::{Val, replace},
    test_support::database_followup::{receipts, row},
};

/// A query of the answer, compiled so many minutes before the read at 08:02.
fn query(id: i64, minutes_before: u32, last_memory_kb: Option<i64>) -> MssqlQueryCompilation {
    let compiled = 8 * 60 + 2 - minutes_before;
    let memory = |kb: Option<i64>| kb.map_or(Val::Null, Val::Int);
    let native = replace(
        &compilation_row(),
        &[
            ("query_id", Val::Int(id)),
            ("count_compiles", Val::Int(7)),
            ("avg_compile_duration", Val::Float(250_000.0)),
            ("last_compile", Val::Text(format!("2020-01-01T{:02}:{:02}:00Z", compiled / 60, compiled % 60))),
            ("avg_compile_memory_kb", Val::Null),
            ("last_compile_memory_kb", memory(last_memory_kb)),
            ("max_compile_memory_kb", memory(last_memory_kb)),
        ],
    );
    CompilationLayout::new(None).unwrap().decode(&native).unwrap()
}

type Rows = Vec<(DiagnosticEvidenceRef, MssqlQueryCompilation)>;

fn rows(queries: &[MssqlQueryCompilation]) -> Rows {
    let reference = |(at, query): (usize, &MssqlQueryCompilation)| {
        (row(QUERY_COMPILATION.id, query.key().unwrap(), at as u32), query.clone())
    };
    queries.iter().enumerate().map(reference).collect()
}

fn borrowed(
    rows: &[(DiagnosticEvidenceRef, MssqlQueryCompilation)],
) -> impl Iterator<Item = Result<(&DiagnosticEvidenceRef, &MssqlQueryCompilation)>> {
    rows.iter().map(|(reference, query)| Ok((reference, query)))
}

fn answered(queries: &[MssqlQueryCompilation], state: SourceState) -> Result<RecentCompilationsAnswer> {
    RecentCompilationsAnswer::from_compilations(receipts(QUERY_COMPILATION.id, state), borrowed(&rows(queries)))
}

fn named(answer: &RecentCompilationsAnswer) -> Vec<&str> {
    answer.heaviest.iter().map(|query| query.counters.identity.query_id.as_str()).collect()
}

fn words(answer: &RecentCompilationsAnswer) -> Vec<String> {
    answer.incident_history_words().map(|message| message.render()).collect()
}

#[test]
fn the_queries_that_needed_the_most_compile_memory_in_the_last_hour_are_named() {
    let queries = [
        query(1, 5, Some(1024)),
        query(2, 5, Some(512 * 1024)),
        query(3, 5, Some(4 * 1024)),
        query(4, 5, Some(2 * 1024)),
        query(5, 61, Some(900 * 1024)),
    ];
    let answer = answered(&queries, SourceState::Collected).unwrap();
    assert_eq!((answer.queries, answer.recent, named(&answer)), (5, 4, vec!["2", "3", "4"]));
    assert_eq!(answer.references().count(), 4);
    let words = words(&answer);
    assert_eq!(
        words[..2],
        [
            "Query Store recorded 4 queries that were compiled in the hour before the read. These needed the most \
             memory for it:",
            "Query 2: its last compilation used 512 MB of memory. It was compiled 7 times, in 250 ms on average.",
        ]
    );
    assert!(words.last().unwrap().contains("doesn't show which one held the memory"), "{words:?}");
    assert!(answer.retained_explanation::<()>().action.is_some());
}

#[test]
fn an_hour_is_the_last_moment_that_counts_as_recent() {
    let answer = answered(&[query(1, 60, None), query(2, 61, None), query(3, 0, None)], SourceState::Partial).unwrap();
    assert_eq!((answer.queries, answer.recent, named(&answer)), (3, 2, vec!["1", "3"]));
}

#[test]
fn an_unknown_size_isnt_shown_as_a_small_one() {
    let answer = answered(&[query(1, 5, None), query(2, 5, Some(0))], SourceState::Collected).unwrap();
    assert_eq!(named(&answer), ["2", "1"]);
    let words = words(&answer);
    assert_eq!(
        words[2],
        "Query 1: SQL Server didn't record how much memory its last compilation used. It was compiled 7 times, in 250 \
         ms on average."
    );
}

#[test]
fn an_answer_without_a_recent_query_gives_no_advice() {
    for (queries, state) in [(vec![], SourceState::Empty), (vec![query(1, 90, Some(1))], SourceState::Partial)] {
        let answer = answered(&queries, state).unwrap();
        assert_eq!((answer.queries as usize, answer.recent), (queries.len(), 0));
        let incident = answer.retained_explanation::<()>();
        assert!(incident.action.is_none() && incident.verify.is_none());
        assert!(incident.mechanism.unwrap().render().contains("in the hour before the read"));
    }
    assert!(answered(&[query(1, 90, None)], SourceState::Empty).is_err());
}

#[test]
fn a_saved_answer_has_to_agree_with_every_query_that_can_still_be_read() {
    let queries = [query(1, 5, Some(10)), query(2, 5, Some(40)), query(3, 5, Some(30)), query(4, 5, Some(20))];
    let answer = answered(&queries, SourceState::Collected).unwrap();
    let rows = rows(&queries);
    let verify = |complete, kept: &Rows| answer.verify_selection(complete, borrowed(kept)).is_ok();
    assert!(verify(true, &rows));
    assert!(!verify(true, &rows[..3].to_vec()));
    for kept in [0..0, 0..1, 1..3, 0..4] {
        assert!(verify(false, &rows[kept.clone()].to_vec()), "{kept:?}");
    }
    let mut heavier = rows.clone();
    heavier[0].1.memory.as_mut().unwrap().last_kb = Some(41.0);
    assert!(!verify(false, &heavier), "a heavier query was there and wasn't named");
    let mut more = rows.clone();
    more.push(self::rows(&[query(5, 5, Some(1))]).remove(0));
    assert!(!verify(false, &more), "the answer had fewer queries");
}

#[test]
fn a_query_of_another_answer_is_refused() {
    let mut other = rows(&[query(1, 5, None)]);
    other[0].0.manifest_sha256 = culprit_model::plan::digest(b"another answer");
    let read = receipts(QUERY_COMPILATION.id, SourceState::Collected);
    assert!(RecentCompilationsAnswer::from_compilations(read, borrowed(&other)).is_err());
}
