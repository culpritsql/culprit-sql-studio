//! A sample about three incidents: two are open, and one opens.
use super::*;
use crate::{
    blocking::PollWatches,
    collector_diagnostics::{IncidentViolation, UpdateViolation},
    diagnostic_revision::{EarlierIncident, EpisodeHistory, NotFollowed, TransitionViolation},
    source_read::tests::{
        at,
        episode::{Episode, Intent, Signal, evidence},
        incident,
    },
};

type Update = DiagnosticUpdate<Episode, Intent>;
type Checkpoint = DiagnosticCheckpoint<Episode>;

fn opened(row: &str) -> Episode {
    let scope = incident(Signal::Waits).scope;
    Episode(EpisodeHistory::start(scope, Signal::Waits, at(0), evidence(row)).unwrap())
}
fn seen_again(before: &Episode, row: &str) -> Episode {
    let mut next = before.clone();
    next.0.observe(&at(1), &evidence(row)).unwrap();
    next
}
fn checkpoint(input: &str, mut episodes: Vec<Episode>) -> Checkpoint {
    episodes.sort_by(|one, other| one.0.id.cmp(&other.0.id));
    let target = incident(Signal::Waits).scope.target;
    let (watches, ended, recorded) = (PollWatches::default(), vec![], vec![]);
    let input = evidence(input).capture_ref();
    DiagnosticCheckpoint { controller_version: 1, target, input, watches, ended, recorded, episodes }
}
/// Each incident of the next sample, together with what it was before.
fn update(steps: &[(Option<&Episode>, Episode)]) -> Update {
    let revision = |(before, next): &(Option<&Episode>, Episode)| {
        DiagnosticRevision::between(*before, next.clone(), at(2).as_str()).unwrap().unwrap()
    };
    let revisions = steps.iter().map(revision).collect::<Vec<_>>();
    let episodes = revisions.iter().map(|revision| revision.episode.clone()).collect();
    DiagnosticUpdate {
        step_id: "a".repeat(64),
        analyzed_at: at(2),
        revisions,
        historical_episodes: vec![],
        checkpoint: checkpoint("sample", episodes),
    }
}
fn ids<'a>(episodes: impl IntoIterator<Item = &'a Episode>) -> BTreeSet<String> {
    episodes.into_iter().map(|episode| episode.0.id.clone()).collect()
}
fn changed(update: &Update) -> BTreeSet<String> {
    ids(update.revisions.iter().map(|revision| &revision.episode))
}

#[test]
fn an_incident_that_is_left_out_stays_as_it_was_or_never_opens() {
    let (one, two, new) = (opened("one"), opened("two"), opened("new"));
    let before = checkpoint("earlier", vec![one.clone(), two.clone()]);
    let whole = update(&[
        (Some(&one), seen_again(&one, "one again")),
        (Some(&two), seen_again(&two, "two again")),
        (None, new.clone()),
    ]);
    assert!(whole.checked_transition(Some(&before)).is_ok());

    let less = whole.clone().without(Some(&before), &ids([&one, &new])).unwrap();
    assert!(less.checked_transition(Some(&before)).is_ok());
    assert_eq!(changed(&less), ids([&two]));
    assert_eq!(ids(&less.checkpoint.episodes), ids([&one, &two]));
    assert!(less.checkpoint.episodes.contains(&one) && !less.checkpoint.episodes.contains(&two));
    assert_ne!(less.step_id, whole.step_id, "it is another step");
    assert_eq!(less.analyzed_at, whole.analyzed_at);

    let nothing = whole.without(Some(&before), &ids([&one, &two, &new])).unwrap();
    assert!(nothing.checked_transition(Some(&before)).is_ok());
    assert!(nothing.revisions.is_empty() && nothing.checkpoint.episodes == before.episodes);
}

/// The oldest had gone, because there was no room for all of them. The one that is left out is older than some of these,
/// so nobody could tell any more that only the oldest are gone.
#[test]
fn who_had_to_make_room_is_there_again_and_can_go_with_the_next_try() {
    let seen_at = |before: &Episode, minute: u32, row: &str, lifecycle: DiagnosticLifecycle| {
        let mut next = before.clone();
        next.0.observe(&at(minute), &evidence(row)).unwrap();
        next.0.lifecycle = lifecycle;
        next
    };
    let uncertain = |name: &str, minute: u32| {
        seen_at(&opened(name), minute, &format!("{name} later"), DiagnosticLifecycle::Uncertain)
    };
    let (refused, older, newer) = (uncertain("refused", 1), uncertain("older", 2), uncertain("newer", 3));
    let before = checkpoint("earlier", vec![refused.clone(), older.clone(), newer.clone()]);
    let again = seen_at(&refused, 4, "refused again", DiagnosticLifecycle::Active);
    let step = DiagnosticRevision::between(Some(&refused), again, at(5).as_str()).unwrap().unwrap();
    let mut whole = update(&[]);
    whole.analyzed_at = at(5);
    whole.checkpoint = checkpoint("sample", vec![step.episode.clone(), newer.clone()]);
    whole.revisions.push(step);
    assert!(whole.checked_transition(Some(&before)).is_ok(), "only the oldest is gone");

    let mut less = whole.without(Some(&before), &ids([&refused])).unwrap();
    assert_eq!(ids(&less.checkpoint.episodes), ids([&refused, &older, &newer]));
    assert!(less.checked_transition(Some(&before)).is_ok());
    assert!(crate::collector_diagnostics::forget_oldest(&mut less.checkpoint.episodes));
    assert_eq!(ids(&less.checkpoint.episodes), ids([&older, &newer]), "now it is the oldest");
    assert!(less.checked_transition(Some(&before)).is_ok());
}

/// The question of such an incident ends nevertheless, and that is all that changes.
#[test]
fn an_incident_that_was_left_out_can_take_a_smaller_step() {
    let (one, two) = (opened("one"), opened("two"));
    let before = checkpoint("earlier", vec![one.clone(), two.clone()]);
    let whole = update(&[(Some(&one), seen_again(&one, "one again")), (Some(&two), seen_again(&two, "two again"))]);
    let less = whole.without(Some(&before), &ids([&one])).unwrap();
    let smaller = |episode: &Episode| {
        let mut next = episode.clone();
        next.0.can_be_named_later = true;
        DiagnosticRevision::between(Some(episode), next, at(2).as_str()).unwrap().unwrap()
    };
    let more = less.clone().with(smaller(&one)).unwrap();
    assert!(more.checked_transition(Some(&before)).is_ok());
    assert_eq!(changed(&more), ids([&one, &two]));
    assert_ne!(more.step_id, less.step_id);
    let unknown = less.clone().with(smaller(&opened("gone"))).unwrap();
    assert_eq!((changed(&unknown), unknown.step_id), (changed(&less), less.step_id), "it has left the checkpoint");
}

#[test]
fn a_broken_rule_names_its_incident_and_the_step_holds_without_it() {
    let (one, two) = (opened("one"), opened("two"));
    let before = checkpoint("earlier", vec![one.clone(), two.clone()]);
    let mut whole = update(&[(Some(&one), seen_again(&one, "one again")), (Some(&two), seen_again(&two, "two again"))]);
    whole.revisions[0].analyzed_at = at(3);
    let broken = [(one.0.id.clone(), IncidentViolation::Revision)].into();
    assert_eq!(whole.checked_transition(Some(&before)).err(), Some(UpdateViolation::Incidents(broken)));
    let less = whole.without(Some(&before), &ids([&one])).unwrap();
    assert!(less.checked_transition(Some(&before)).is_ok());
}

/// It names the one before it, so that a person sees that it's the same trouble. What it says has to be true.
#[test]
fn a_new_incident_only_names_one_that_really_ended_so() {
    let mut ended = opened("one");
    ended.0.stop_following(true, NotFollowed { rule: None, since: at(1) }).unwrap();
    let truth = EarlierIncident {
        id: ended.0.id.clone(),
        first_seen_at: ended.0.first_seen_at.clone(),
        lifecycle: DiagnosticLifecycle::NotFollowed,
        ended_at: at(1),
    };
    let named = |before: &Episode, earlier: &EarlierIncident| {
        let mut new = opened("new");
        new.0.earlier = Some(earlier.clone());
        let id = new.0.id.clone();
        let mut update = update(&[(None, new)]);
        update.checkpoint = checkpoint("sample", vec![before.clone(), update.revisions[0].episode.clone()]);
        let checked = update.checked_transition(Some(&checkpoint("earlier", vec![before.clone()]))).map(drop);
        let untrue = IncidentViolation::Transition(TransitionViolation::EarlierIncident);
        (checked, Err::<(), _>(UpdateViolation::Incidents([(id, untrue)].into())))
    };
    assert_eq!(named(&ended, &truth).0, Ok(()));
    let wrong = [
        named(&opened("one"), &truth),
        named(&ended, &EarlierIncident { ended_at: at(0), ..truth.clone() }),
        named(&ended, &EarlierIncident { lifecycle: DiagnosticLifecycle::NoLongerObserved, ..truth.clone() }),
        named(&ended, &EarlierIncident { id: opened("another").0.id, ..truth.clone() }),
    ];
    for (checked, untrue) in wrong {
        assert_eq!(checked, untrue);
    }

    // Later samples don't change what it says about the other one.
    let mut open = opened("new");
    open.0.earlier = Some(truth);
    let mut next = seen_again(&open, "new again");
    next.0.earlier = None;
    let before = checkpoint("earlier", vec![open.clone()]);
    let mut later = update(&[(Some(&open), seen_again(&open, "new again"))]);
    assert!(later.checked_transition(Some(&before)).is_ok());
    next.0.revision = later.revisions[0].episode.0.revision;
    later.revisions[0].episode = next;
    later.revisions[0].id = later.revisions[0].expected_id().unwrap();
    let changed = IncidentViolation::Transition(TransitionViolation::EarlierIncident);
    let expected = UpdateViolation::Incidents([(open.0.id, changed)].into());
    assert_eq!(later.checked_transition(Some(&before)).err(), Some(expected));
}
