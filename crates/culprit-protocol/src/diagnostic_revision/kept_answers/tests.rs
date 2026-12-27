use super::*;
use AnsweredPart::{ObjectName, Text};
use culprit_model::{CaptureIdentity, identity::CaptureRevision};

fn capture(id: &str) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: id.into(),
            revision: Some(CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() }),
        },
        manifest_sha256: "1".repeat(64).into(),
        source_scope_id: "2".repeat(64),
    }
}

fn session(id: &str) -> NativeActivityIdentity {
    NativeActivityIdentity { id: id.into(), generation: "2026-11-13T10:00:00Z".into() }
}

/// An answer with these texts. A session whose name begins with `blocker` was in the way.
pub(in crate::diagnostic_revision) fn texts(id: &str, sessions: &[&str]) -> NewAnswer {
    let blockers = sessions.iter().filter(|name| name.starts_with("blocker"));
    let in_the_way = blockers.map(|name| session(name)).collect();
    let mut answer = NewAnswer { capture: capture(id), says: Vec::new(), in_the_way };
    sessions.iter().for_each(|name| answer.say(&session(name), BTreeSet::from([Text]), None));
    answer
}

fn ids(kept: &[KeptAnswer]) -> Vec<&str> {
    kept.iter().map(|one| one.capture.capture.observation_id.as_str()).collect()
}

fn kept(answers: Vec<NewAnswer>) -> Vec<KeptAnswer> {
    let mut kept = Vec::new();
    for answer in answers {
        let before = kept.clone();
        keep(&mut kept, answer);
        assert!(are_valid(&kept));
        assert!(follow(&before, &kept), "{:?} can't become {:?}", ids(&before), ids(&kept));
    }
    kept
}

#[test]
fn an_answer_stays_only_for_what_no_earlier_one_said() {
    let again = kept(vec![texts("first", &["blocker", "waiter"]), texts("again", &["blocker"])]);
    assert_eq!(ids(&again), ["first"], "the same session has another text by now, and that belongs to a later time");

    let mut names = texts("names", &["waiter"]);
    names.say(&session("waiter"), BTreeSet::from([ObjectName]), None);
    let both = kept(vec![texts("first", &["blocker", "waiter"]), names, texts("nothing", &[])]);
    assert_eq!(ids(&both), ["first", "names"]);
    let new = AnsweredSession { text_key: None, session: session("waiter"), parts: BTreeSet::from([ObjectName]) };
    assert_eq!(both[1].adds, [new], "the text was known");
}

#[test]
fn the_text_of_a_blocker_stays_when_a_case_has_too_many_answers() {
    let four = || ["blocker 1", "waiter 1", "waiter 2", "waiter 3"].map(|name| texts(name, &[name]));
    let with = |fifth: &str| ids(&kept(four().into_iter().chain([texts(fifth, &[fifth])]).collect())).join(", ");
    assert_eq!(with("waiter 4"), "blocker 1, waiter 1, waiter 2, waiter 3");
    assert_eq!(with("blocker 2"), "blocker 1, waiter 1, waiter 2, blocker 2");

    let blockers = (1..=5).map(|at| format!("blocker {at}")).collect::<Vec<_>>();
    let all = kept(blockers.iter().map(|name| texts(name, &[name])).collect());
    assert_eq!(ids(&all), ["blocker 1", "blocker 2", "blocker 3", "blocker 4"]);
}

#[test]
fn a_later_revision_never_loses_an_answer() {
    let four = kept(["blocker", "waiter 1", "waiter 2", "waiter 3"].map(|name| texts(name, &[name])).into());
    assert!(follow(&[], &four));
    for at in 0..four.len() {
        let mut fewer = four.clone();
        fewer.remove(at);
        assert!(!follow(&four, &fewer), "{at}");
    }
    let mut new = four[0].clone();
    new.capture = capture("new");
    let instead_of = |at: usize, new: KeptAnswer| {
        let mut changed = four.clone();
        changed.remove(at);
        changed.push(new);
        follow(&four, &changed)
    };
    assert!(instead_of(3, new.clone()));
    assert!(!instead_of(0, new.clone()), "it has the text of the blocker");
    assert!(!instead_of(3, KeptAnswer { has_text_of_a_blocker: false, ..new.clone() }));
    let two = &four[..2];
    assert!(!follow(two, &[four[0].clone(), new]), "there was still room for it");
    let (first, second) = (four[0].clone(), four[1].clone());
    assert!(!follow(two, &[second, first]), "the order is that of the reads");
}
