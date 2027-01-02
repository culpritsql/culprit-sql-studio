use super::*;
use crate::reads::progress::test_support::{
    BACKEND, REQUEST, Reader, actor, copy_progress, progress_reader, scripted_reader,
};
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

/// A list leaves out a session that it names twice. Here the whole question is about that one session.
#[tokio::test]
async fn a_session_that_the_server_names_twice_is_not_asked_about() {
    let mut reader = scripted_reader();
    reader.replies[2].as_mut().unwrap().push(actor(BACKEND, REQUEST));
    let endpoint = ("fixture.invalid", 5432);
    let budget = CollectionBudget::default();
    let read = capture(&mut reader, endpoint, 42, None, &budget, Mode::Retained, PROFILE.grammar()).await;
    assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::InvalidPage);
    assert_eq!(reader.calls.len(), 3);
}

/// Otherwise a report about a request says that it saw everything, or names a reason that isn't true.
#[tokio::test]
async fn only_a_copy_that_was_found_on_a_known_server_is_all_there_is_to_say() {
    let copy = || Some(copy_progress(&[]));
    let mut unknown_server = progress_reader(180_000, 0, copy());
    unknown_server.replies[1] = Err(Error::new(ErrorCode::PermissionDenied, "denied"));
    for (reader, mode, why) in [
        (progress_reader(180_000, 0, copy()), Mode::CurrentWork, None),
        (unknown_server, Mode::CurrentWork, Some(WhyPartial::UnknownServer)),
        (progress_reader(180_000, 1, None), Mode::CurrentWork, Some(WhyPartial::OnlyAsked)),
        (scripted_reader(), Mode::Retained, Some(WhyPartial::OnlyAsked)),
        (progress_reader(180_000, 4, None), Mode::Retained, Some(WhyPartial::OnlyAsked)),
    ] {
        let coverage = match selected(reader, mode).await {
            PostgresProgressFrame::Maintenance(read) => read.coverage,
            PostgresProgressFrame::CurrentWork(read) => read.coverage,
        };
        assert_eq!((coverage.why_partial, coverage.complete_scope), (why, why.is_none()));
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
