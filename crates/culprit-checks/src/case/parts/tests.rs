use super::{CasePart, Refusal};
use culprit_model::{
    EngineRefusal, Error, ErrorCode,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    message,
};
use std::collections::BTreeSet;

const READ_AT: &str = "2026-03-04T10:00:01Z";

fn parts() -> [CasePart<'static>; 13] {
    [
        CasePart::EarlierAnswer,
        CasePart::ChainAnswer,
        CasePart::Opening,
        CasePart::Report,
        CasePart::StatementText,
        CasePart::LaterAnswer(|why| message!("view.secondary_recovery.without_answer", why = why)),
        CasePart::Log,
        CasePart::Machines { read_at: READ_AT },
        CasePart::Pattern,
        CasePart::QueryHistory,
        CasePart::SeenLater,
        CasePart::End,
        CasePart::Other,
    ]
}

#[test]
fn every_part_says_what_is_missing_and_why() {
    let reasons = [
        (DeliveryProblem::Integrity.error(), Refusal::Contradicts, "contradicts itself or belongs to something else"),
        (CollectionStop::InvalidPage.error(), Refusal::Contradicts, "contradicts itself or belongs to something else"),
        (Error::invalid("minus one row"), Refusal::Contradicts, "contradicts itself or belongs to something else"),
        (OutboxProblem::Integrity.error(), Refusal::Unreadable, "damaged or no longer there"),
        (OutboxProblem::MissingCapture.error(), Refusal::Unreadable, "damaged or no longer there"),
        (DeliveryProblem::UnsupportedSchema.error(), Refusal::OtherForm, "This version of Culprit can't read"),
        (
            EngineRefusal::unknown("fixture").into(),
            Refusal::EngineMissing,
            "a database engine that this program doesn't have",
        ),
        (DeliveryProblem::Capacity.error(), Refusal::TooLarge, "too large"),
        (OutboxProblem::NoRoom.error(), Refusal::NoRoom, "is there, but this analysis had no room for it"),
        (Error::new(ErrorCode::Internal, "nobody knows"), Refusal::Unknown, "Culprit failed"),
    ];
    for (reason, refusal, why) in reasons {
        assert_eq!(Refusal::of(&reason), refusal);
        let said: BTreeSet<_> = parts().into_iter().map(|part| part.missing(&reason).render()).collect();
        assert_eq!(said.len(), parts().len(), "each part has words of its own");
        for sentence in said {
            assert!(sentence.contains(why), "{sentence}");
        }
    }
}

/// Only what was read and found wrong takes back what an answer once said.
#[test]
fn what_nobody_could_read_says_nothing_against_the_content() {
    for in_doubt in [Refusal::Contradicts, Refusal::Unknown] {
        assert!(in_doubt.doubts_the_content(), "{in_doubt:?}");
    }
    let unread = [Refusal::Unreadable, Refusal::OtherForm, Refusal::EngineMissing, Refusal::TooLarge, Refusal::NoRoom];
    for unread in unread {
        assert!(!unread.doubts_the_content(), "{unread:?}");
    }
}

/// No link of the incident leads to a read of the machines, so only its time says which one it was.
#[test]
fn a_read_of_the_machines_that_is_missing_is_named_by_its_time() {
    let said = CasePart::Machines { read_at: READ_AT }.missing(&OutboxProblem::NoRoom.error()).render();
    assert!(said.contains(READ_AT), "{said}");
}
