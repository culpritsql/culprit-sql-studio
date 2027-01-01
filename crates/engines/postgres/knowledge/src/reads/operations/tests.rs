use crate::{scan::ScanOperations, scan_sources::CHECKSUM_FAILURES};
use culprit_model::{Coverage, Result, SourceState, coverage::source_outcome, resources::OperationalCounterKind};
use culprit_protocol::{
    CollectionStop,
    text_query::{Row, scripted::Reader},
};

async fn with_checksum_read(version: u32, checksum: Option<Result<Vec<Row>>>) -> (ScanOperations, Coverage) {
    // The archive counter is independent of checksum access. Keep it in every source combination.
    let archive = Row::from_fields([
        ("archived_count".into(), Some("23".into())),
        ("failed_count".into(), Some("2".into())),
        ("stats_reset".into(), None),
        ("last_archived_time".into(), None),
        ("last_failed_time".into(), None),
    ]);
    let mut reader = Reader { replies: [Ok(vec![]), Ok(vec![archive]), Ok(vec![])].into(), ..Reader::default() };
    let expected = usize::from(checksum.is_some());
    reader.replies.extend(checksum);
    reader.replies.push_back(Ok(vec![]));
    let (operations, coverage) = super::collect(&mut reader, version, "shop").await;
    assert!(reader.replies.is_empty());
    assert_eq!(reader.calls.iter().filter(|sql| sql.contains("checksum_failures")).count(), expected);
    assert!(
        operations
            .counters
            .iter()
            .any(|entry| entry.kind == OperationalCounterKind::ArchiveFailures && entry.count == 2.0)
    );
    (operations, coverage)
}

#[tokio::test]
async fn checksum_access_failure_is_recorded_without_losing_other_database_evidence() {
    let (operations, coverage) = with_checksum_read(120_000, Some(Err(CollectionStop::TimedOut.error()))).await;
    let (_, _, notes, outcomes) = coverage.into_parts();
    let outcome = source_outcome(&outcomes, CHECKSUM_FAILURES.name).expect("checksum read outcome");
    assert_eq!(outcome.state, SourceState::Unavailable);
    assert!(outcome.reason.is_some());
    assert!(notes.iter().any(|note| note.collector == CHECKSUM_FAILURES.name));
    assert_eq!(operations.counters.len(), 1);
}

#[tokio::test]
async fn pre_twelve_skips_the_checksum_read_and_records_it_as_inapplicable() {
    let (_, coverage) = with_checksum_read(110_019, None).await;
    let (_, _, notes, outcomes) = coverage.into_parts();
    let outcome = source_outcome(&outcomes, CHECKSUM_FAILURES.name).expect("unsupported check");
    assert_eq!(outcome.state, SourceState::NotApplicable);
    assert!(outcome.reason.is_some());
    assert!(!notes.iter().any(|note| note.collector == CHECKSUM_FAILURES.name));
}

/// The oldest ages come first, so those that the list lacks stop nothing. The report still says that there are more.
#[tokio::test]
async fn ages_of_more_tables_than_a_session_takes_say_how_many_there_are() {
    for (all, state) in [("2", SourceState::Collected), ("12000", SourceState::Partial)] {
        let age = |subject: &str| {
            let fields = [("subject", subject), ("age", "7"), ("freeze_max", "400000000"), ("all_rows", all)];
            Row::from_fields(fields.map(|(name, value)| (name.to_owned(), Some(value.to_owned()))))
        };
        let mut replies = vec![Ok(vec![age("shop"), age("public.orders")])];
        replies.extend(vec![Ok(vec![]); 5]);
        let mut reader = Reader { replies: replies.into(), ..Reader::default() };
        let (operations, coverage) = super::collect(&mut reader, 180_000, "shop").await;
        let subjects: Vec<_> = operations.freeze_ages.iter().map(|age| &*age.subject).collect();
        assert_eq!(subjects, ["shop", "public.orders"]);
        let outcomes = coverage.outcomes();
        let ages = source_outcome(&outcomes, crate::PostgresRead::Freeze.source().name).unwrap();
        assert_eq!(ages.state, state);
        let said = ages.reason.as_ref().map(|reason| reason.text().contains("first 2 of the 12,000 rows"));
        assert_eq!(said, (state == SourceState::Partial).then_some(true));
    }
}

fn checksum_row(count: Option<&str>, last_at: Option<&str>) -> Row {
    Row::from_fields([
        ("count".into(), count.map(str::to_owned)),
        ("since".into(), Some("2026-10-11T12:30:45.000001Z".into())),
        ("last_at".into(), last_at.map(str::to_owned)),
    ])
}

#[tokio::test]
async fn checksum_coverage_distinguishes_empty_measured_zero_and_recorded_events() {
    const LAST: &str = "2026-10-12T12:30:45.000001Z";
    for (rows, state, expected_failure) in [
        (vec![], SourceState::Empty, false),
        (vec![checksum_row(Some("0"), None)], SourceState::Collected, false),
        (vec![checksum_row(Some("4"), Some(LAST))], SourceState::Collected, true),
    ] {
        let (operations, coverage) = with_checksum_read(120_000, Some(Ok(rows))).await;
        let (_, _, notes, outcomes) = coverage.into_parts();
        assert_eq!(source_outcome(&outcomes, CHECKSUM_FAILURES.name).unwrap().state, state);
        assert!(notes.iter().all(|note| note.collector != CHECKSUM_FAILURES.name));
        let failures: Vec<_> =
            operations.counters.iter().filter(|entry| entry.kind == OperationalCounterKind::ChecksumFailures).collect();
        if expected_failure {
            assert_eq!(failures.len(), 1);
            let failure = failures[0];
            assert_eq!(failure.count, 4.0);
            assert_eq!(failure.subject, "shop");
            assert_eq!(failure.scope, culprit_model::resources::FileScope::Database);
            assert_eq!(failure.since.as_deref(), Some("2026-10-11T12:30:45.000001Z"));
            assert_eq!(failure.last_event_at.as_deref(), Some(LAST));
        } else {
            assert!(failures.is_empty());
        }
    }
}

#[tokio::test]
async fn invalid_or_duplicate_checksum_rows_are_unavailable_not_an_empty_success() {
    for rows in [
        vec![checksum_row(None, None)],
        vec![checksum_row(Some("-1"), None)],
        vec![checksum_row(Some("9007199254740993"), None)],
        vec![checksum_row(Some("4"), Some("not a clock"))],
        vec![checksum_row(Some("4"), None), checksum_row(Some("4"), None)],
    ] {
        let (operations, coverage) = with_checksum_read(120_000, Some(Ok(rows))).await;
        let (_, _, notes, outcomes) = coverage.into_parts();
        assert_eq!(source_outcome(&outcomes, CHECKSUM_FAILURES.name).unwrap().state, SourceState::Unavailable);
        assert!(notes.iter().any(|note| note.collector == CHECKSUM_FAILURES.name));
        assert_eq!(operations.counters.len(), 1);
    }
}
