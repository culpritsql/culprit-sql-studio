use super::*;
use crate::{
    query_store::reads::{compilation::CompilationLayout, fixture::compilation_row},
    row::{Val, replace},
    test_support::{
        database_followup::{receipts, row},
        told,
    },
};
use culprit_model::derived_diagnosis::DerivedClaimKind;

fn query(id: i64, last_memory_kb: Option<i64>) -> MssqlQueryCompilation {
    let memory = |kb: Option<i64>| kb.map_or(Val::Null, Val::Int);
    let native = replace(
        &compilation_row(),
        &[
            ("query_id", Val::Int(id)),
            ("count_compiles", Val::Int(7)),
            ("avg_compile_duration", Val::Float(250_000.0)),
            ("last_compile", Val::Text("2020-01-01T07:57:00Z".into())),
            ("avg_compile_memory_kb", Val::Null),
            ("last_compile_memory_kb", memory(last_memory_kb)),
            ("max_compile_memory_kb", memory(last_memory_kb)),
        ],
    );
    CompilationLayout::Heaviest.decode(&native, &culprit_protocol::QueryIdGeneration::InTarget).unwrap()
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
fn the_queries_that_needed_the_most_compile_memory_are_named() {
    let queries =
        [query(1, Some(1024)), query(2, Some(512 * 1024)), query(3, Some(4 * 1024)), query(4, Some(2 * 1024))];
    let answer = answered(&queries, SourceState::Collected).unwrap();
    assert_eq!((answer.queries, named(&answer)), (4, vec!["2", "3", "4"]));
    assert_eq!(answer.references().count(), 4);
    let words = words(&answer);
    assert_eq!(
        words[..2],
        [
            "These queries needed the most memory to compile in the hour before the read, as far as Query Store \
             recorded it:",
            "Query 2: its last compilation used 512 MB of memory. It was compiled 7 times, in 250 ms on average.",
        ]
    );
    assert!(words.last().unwrap().contains("doesn't show which one held the memory"), "{words:?}");
    assert!(answer.retained_explanation().action.is_some());
}

#[test]
fn an_answer_that_left_queries_out_says_so() {
    let queries = [query(1, Some(1024))];
    let said = |state| words(&answered(&queries, state).unwrap()).iter().any(|text| text.contains("isn't complete"));
    assert!(said(SourceState::Partial) && !said(SourceState::Collected));
}

#[test]
fn an_answer_has_at_most_the_rows_that_the_read_keeps() {
    let queries = (1..=21).map(|id| query(id, Some(id))).collect::<Vec<_>>();
    assert_eq!(answered(&queries[..20], SourceState::Partial).unwrap().queries, 20);
    assert!(answered(&queries, SourceState::Partial).is_err());
}

#[test]
fn an_unknown_size_isnt_shown_as_a_small_one() {
    let answer = answered(&[query(1, None), query(2, Some(0))], SourceState::Collected).unwrap();
    assert_eq!(named(&answer), ["2", "1"]);
    let words = words(&answer);
    assert_eq!(
        words[2],
        "Query 1: SQL Server didn't record how much memory its last compilation used. It was compiled 7 times, in 250 \
         ms on average."
    );
}

#[test]
fn an_empty_answer_is_only_an_answer_when_query_store_was_recording() {
    let nothing = answered(&[], SourceState::Empty).unwrap().retained_explanation();
    let [(DerivedClaimKind::Observed, said)] = nothing.claims.as_slice() else { panic!("{:?}", nothing.claims) };
    let empty = "Nothing was compiled in the hour before the read, as far as Query Store recorded it.";
    assert_eq!(said.render(), empty);
    assert!(nothing.action.is_none() && nothing.verify.is_none());

    let unknown = answered(&[], SourceState::Unavailable).unwrap().retained_explanation();
    let said = told(&unknown);
    assert!(said.contains("wasn't recording") && !said.contains("Nothing was compiled"), "{said}");
    assert!(unknown.action.unwrap().render().contains("sys.database_query_store_options") && unknown.verify.is_none());
    for state in [SourceState::Empty, SourceState::Unavailable] {
        assert!(answered(&[query(1, None)], state).is_err(), "{state:?}");
    }
}

#[test]
fn a_saved_answer_has_to_agree_with_every_query_that_can_still_be_read() {
    let queries = [query(1, Some(10)), query(2, Some(40)), query(3, Some(30)), query(4, Some(20))];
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
    more.push(self::rows(&[query(5, Some(1))]).remove(0));
    assert!(!verify(false, &more), "the answer had fewer queries");
}

#[test]
fn a_query_of_another_answer_is_refused() {
    let mut other = rows(&[query(1, None)]);
    other[0].0.manifest_sha256 = culprit_model::plan::digest(b"another answer").into();
    let read = receipts(QUERY_COMPILATION.id, SourceState::Collected);
    assert!(RecentCompilationsAnswer::from_compilations(read, borrowed(&other)).is_err());
}
