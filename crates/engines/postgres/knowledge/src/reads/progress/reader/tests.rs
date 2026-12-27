use super::*;
use crate::reads::progress::test_support::{Reader, copy_progress, progress_reader, scripted_reader};
use culprit_postgres_portable::PROFILE;

async fn selected(mut reader: Reader, mode: Mode) -> PostgresProgressFrame {
    let read = capture(
        &mut reader,
        ("fixture.invalid", 5432),
        42,
        None,
        &CollectionBudget::default(),
        mode,
        PROFILE.grammar(),
    )
    .await
    .unwrap();
    assert!(reader.replies.is_empty());
    read.progress
}

#[tokio::test]
async fn maintenance_and_copy_membership_count_only_their_own_observation() {
    use FocusedRequestMembership::{NotObserved, Observed};
    let copy = progress_reader(180_000, 0, Some(copy_progress(&[])));
    for (reader, mode, expected) in [
        (scripted_reader(), Mode::Retained, Observed),
        (progress_reader(180_000, 4, None), Mode::Retained, NotObserved),
        (copy, Mode::CurrentWork, Observed),
        (progress_reader(180_000, 1, None), Mode::CurrentWork, NotObserved),
    ] {
        let (coverage, outcome, rows) = match (mode, selected(reader, mode).await) {
            (Mode::Retained, PostgresProgressFrame::Maintenance(read)) => {
                (read.coverage, read.outcome, read.observations.len())
            }
            (Mode::CurrentWork, PostgresProgressFrame::CurrentWork(read)) => {
                (read.coverage, read.outcome, read.observations.len())
            }
            _ => panic!("another progress source answered the request"),
        };
        assert_eq!(outcome.membership, expected);
        assert_eq!(coverage.records, u32::from(expected == Observed));
        assert_eq!(rows, coverage.records as usize);
    }
}

#[tokio::test]
async fn denied_maintenance_visibility_survives_later_unsupported_views() {
    let mut reader = progress_reader(180_000, 4, None);
    reader.replies[3] = Err(Error::new(ErrorCode::PermissionDenied, "denied"));
    reader.replies[4] = Err(Error::new(ErrorCode::Unsupported, "unsupported"));
    let PostgresProgressFrame::Maintenance(read) = selected(reader, Mode::Retained).await else { panic!() };
    assert_eq!(read.outcome.membership, FocusedRequestMembership::Unavailable);
    assert_eq!(read.coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(read.coverage.records, 0);
    assert!(read.observations.is_empty());
}
