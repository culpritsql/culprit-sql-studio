use super::{CasePart, Refusal};
use culprit_model::{
    Error, ErrorCode,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    message,
};
use std::collections::BTreeSet;

fn parts() -> [CasePart; 13] {
    [
        CasePart::EarlierAnswer,
        CasePart::ChainAnswer,
        CasePart::Opening,
        CasePart::Report,
        CasePart::StatementText,
        CasePart::LaterAnswer(|why| message!("view.secondary_recovery.without_answer", why = why)),
        CasePart::Log,
        CasePart::Machines,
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
        (DeliveryProblem::Capacity.error(), Refusal::TooLarge, "too large"),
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
    let in_doubt = [Refusal::Contradicts, Refusal::Unknown, Refusal::Unreadable, Refusal::OtherForm, Refusal::TooLarge]
        .map(Refusal::doubts_the_content);
    assert_eq!(in_doubt, [true, true, false, false, false]);
}
