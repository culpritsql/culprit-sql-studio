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
