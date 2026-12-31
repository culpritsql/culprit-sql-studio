//! The server shows the caches only while a request runs, and a short one is over before anybody can ask about it.
use super::{
    PostgresAnswer, PostgresQuestion, SourceReadAnswer, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
    SourceReadStageState, SourceReadStages,
    fixture::{Trial, parent, recorded, trial},
};
use crate::telemetry::{CollectionDescription, DiagnosticEpisode, ExportedRecord};
use culprit_model::{NativeActivityIdentity, SourceState};
use culprit_postgres_knowledge::{
    family::activity::statement_identity, transaction_metadata::prerequisite::PostgresPrerequisite,
};
use culprit_protocol::{DiagnosticEvidenceRef, diagnostic_revision::Recurrence};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata);
const POLLED: &str = "2020-01-01T12:01:10Z";

type Seen = (DiagnosticEpisode, CollectionDescription, ExportedRecord, DiagnosticEvidenceRef);

/// The first question got nothing but this state, and a later poll sees the session's next request wait for the same.
fn answered_only_with(state: SourceState) -> (Trial, Seen) {
    let mut trial = trial();
    let mut nothing = trial.answer.clone();
    (nothing.source_state, nothing.observation, nothing.request_end) = (state, None, None);
    nothing.overflowed_backends.clear();
    assert!(nothing.is_valid(), "{state:?}");
    let has_answer = |episode: &&mut DiagnosticEpisode| episode.source_reads.get(QUESTION).is_some();
    let episode = trial.checkpoint.episodes.iter_mut().find(has_answer).unwrap();
    let mut first = episode.source_reads.get(QUESTION).unwrap().clone();
    let answer = Box::new(SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(Box::new(nothing))));
    first.state = SourceReadStageState::Answered { answer };
    episode.source_reads = SourceReadStages::from_stages(vec![first]).unwrap();
    let seen = next_request(&trial);
    (trial, seen)
}

fn next_request(trial: &Trial) -> Seen {
    let (source, mut actor) = parent(POLLED);
    let began = "2020-01-01T12:01:09.500000Z";
    let request = NativeActivityIdentity { generation: began.into(), ..actor.key.request.clone().unwrap() };
    actor.statement_identity =
        Some(statement_identity(&actor.key.session.id, &actor.key.session.generation, &request.generation));
    actor.key.request = Some(request);
    recorded(trial, source, actor.into(), POLLED, 3)
}

fn proposed((episode, source, row, reference): &Seen) -> Option<SourceReadFocus> {
    SourceReadFocus::from_followup_input(QUESTION, episode, source, reference, row).unwrap()
}

fn after_samples(episode: &DiagnosticEpisode, samples: u32) -> DiagnosticEpisode {
    let mut episode = episode.clone();
    let Some(Recurrence::Wait(seen)) = &mut episode.recurrence else { panic!("a wait that comes back") };
    seen.samples = samples;
    episode
}

#[test]
fn a_question_that_came_too_late_goes_to_the_next_request_that_waits_and_takes_its_place() {
    let (_, seen) = answered_only_with(SourceState::Empty);
    let (episode, _, _, reference) = &seen;
    let focus = proposed(&seen).unwrap();
    let SourceReadPrerequisite::Postgres(proof) = &focus.prerequisite else { panic!() };
    assert!(matches!(proof, PostgresPrerequisite::ObservedNextTransactionMetadataWait { .. }), "{proof:?}");
    assert_eq!(&*focus.basis, reference);
    let first = episode.source_reads.get(QUESTION).unwrap().focus.clone();
    assert!(episode.may_ask_about_the_next(&first));

    let asked = episode.enroll_source_read(focus.clone()).unwrap();
    assert!(asked.is_valid());
    assert_eq!(asked.source_reads.len(), 1);
    assert!(asked.source_reads.get_focus(&first).is_none());
    // The collector closes the first question only after its answer is stored, and a poll can come before that.
    assert!(asked.may_ask_about_the_next(&first));
    assert!(!asked.may_ask_about_the_next(&focus), "nobody has asked it yet");
    assert_eq!(asked.source_reads.get_focus(&focus).unwrap().state, SourceReadStageState::Pending);
}

/// Requests that are all short would otherwise cost a read after every poll, for hours.
#[test]
fn it_is_asked_again_less_and_less_often() {
    let (_, seen) = answered_only_with(SourceState::Empty);
    let focus = proposed(&seen).unwrap();
    let asks_after: Vec<_> =
        (1..=17).filter(|samples| focus.continuation_due(&after_samples(&seen.0, *samples), 0)).collect();
    assert_eq!(asks_after, [1, 2, 4, 8, 16]);

    // It has a request to ask about now, and that can be over soon. So it no longer waits for one of these polls.
    let asked = seen.0.enroll_source_read(focus.clone()).unwrap();
    assert!((1..=17).all(|samples| focus.continuation_due(&after_samples(&asked, samples), 0)));
}

#[test]
fn an_answer_that_says_something_or_that_nobody_may_read_stays() {
    let read = trial();
    let refused = answered_only_with(SourceState::Unavailable);
    for (seen, why) in [(next_request(&read), "it has its answer"), (refused.1, "another read is refused too")] {
        assert_eq!(proposed(&seen), None, "{why}");
        let focus = seen.0.source_reads.get(QUESTION).unwrap().focus.clone();
        assert!(!seen.0.may_ask_about_the_next(&focus), "{why}");
    }
}
