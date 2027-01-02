use super::*;
use crate::{
    blocking::made_up_engine::ANYBODY,
    case::{
        JudgedCase, Role, Status,
        tests::{FIRST, LATER, edge, saved, seen},
    },
};
use culprit_model::derived_diagnosis::PreparedTransaction;
use culprit_protocol::derived_diagnosis::participants::DerivedParticipants;

const BEFORE: &str = "2026-11-13T10:59:00Z";

fn named() -> PreparedTransaction {
    PreparedTransaction::named("'order-7'".into(), ["END WELL", "END BADLY"])
}

type Owners<'a> = &'a [(&'a str, PreparedTransaction)];

/// What one look showed: sessions that have waited for so long, each for prepared transactions. A server without a name for
/// one says `0`.
fn look(at: &str, waits: &[(&str, u64, Owners<'_>)]) -> DerivedParticipants {
    let mut read = DerivedParticipants::default();
    let mut ids = std::collections::BTreeMap::new();
    for (session, waited, owners) in waits {
        let waiter = read.add(seen(session, Role::Affected, at, Some(true))).unwrap();
        for (native_id, known) in *owners {
            let id = ids.entry(*native_id).or_insert_with(|| {
                let owner = TransactionWaitOwner::Prepared;
                let actor =
                    DerivedActor::WaitOwner(ActivityWaitOwner::Transaction { native_id: (*native_id).into(), owner });
                let mut entry = DerivedParticipant::new(Some(actor), DerivedWhen::look(at), [Role::HeadBlocker]);
                entry.unseen = Some(DerivedUnseen::Prepared(known.clone()));
                entry.evidence = edge(session, "0", 0).evidence;
                read.add(entry).unwrap()
            });
            read.connect(DerivedWaitEdge { observed_at: at.into(), ..edge(&waiter, id, *waited) }).unwrap();
        }
    }
    read
}

fn both(one: &DerivedParticipants, other: &DerivedParticipants) -> JudgedCase {
    let mut case = Case::default();
    case.merge(one.clone()).unwrap();
    case.merge(other.clone()).unwrap();
    let judged = case.judge(ANYBODY);
    assert!(judged.participants.is_valid());
    judged
}

fn heads(judged: &JudgedCase) -> Vec<(&str, Option<&DerivedUnseen>, usize)> {
    let entries = judged.participants.entries.iter().filter(|entry| entry.is(Role::HeadBlocker));
    let mut heads: Vec<_> = entries.map(|entry| (entry.id(), entry.unseen.as_ref(), entry.roles.len())).collect();
    heads.sort_by_key(|(id, ..)| *id);
    heads
}

/// The poll says that session 75 waits for a prepared transaction. The question a minute later says for which one.
#[test]
fn a_wait_that_two_looks_saw_has_one_blocker_if_only_one_of_them_named_it() {
    let poll = |known| look(FIRST, &[("75", 40_000, &[("0", known)])]);
    let answer = look(LATER, &[("75", 100_000, &[("xid 1943", named())])]);
    let name = DerivedUnseen::Prepared(named());
    for poll in [poll(PreparedTransaction::NotTold), poll(PreparedTransaction::Ended)] {
        for judged in [both(&poll, &answer), both(&answer, &poll)] {
            assert_eq!(heads(&judged), [("xid 1943", Some(&name), 2)], "it had the lock at both times");
            let edges = &judged.participants.edges;
            assert!(edges.len() == 2 && edges.iter().all(|edge| edge.blocker_id() == Some("xid 1943")));
            assert_eq!(judged.verdict.status, Status::ActorOnly);
        }
    }
}

#[test]
fn a_look_from_before_the_wait_or_at_another_session_says_nothing_about_who_it_was() {
    let unnamed = || ("0", PreparedTransaction::NotTold);
    let poll = look(FIRST, &[("75", 40_000, &[unnamed()])]);
    for (answer, why) in [
        (look(LATER, &[("75", 59_000, &[("xid 1943", named())])]), "this wait began after the poll"),
        (look(LATER, &[("76", 100_000, &[("xid 1943", named())])]), "somebody else waits"),
    ] {
        assert_eq!(heads(&both(&poll, &answer)).len(), 2, "{why}");
    }
    let mut undated = look(LATER, &[("75", 100_000, &[("xid 1943", named())])]);
    undated.edges[0].elapsed_ms = None;
    assert_eq!(heads(&both(&poll, &undated)).len(), 2, "nobody knows since when it waits");
    // A wait for another lock is another wait, however long it lasted.
    for (known, later) in [(["ROW_LOCK", "write"], ["TABLE", "write"]), (["ROW_LOCK", "write"], ["ROW_LOCK", "read"])] {
        let waits_for = |mut look: DerivedParticipants, [wait_type, mode]: [&str; 2]| {
            (look.edges[0].wait_type, look.edges[0].mode) = (Some(wait_type.into()), Some(mode.into()));
            look
        };
        let answer = || look(LATER, &[("75", 100_000, &[("xid 1943", named())])]);
        assert_eq!(heads(&both(&waits_for(poll.clone(), known), &waits_for(answer(), known))).len(), 1);
        assert_eq!(heads(&both(&waits_for(poll.clone(), known), &waits_for(answer(), later))).len(), 2, "{later:?}");
    }
    // The poll can also be the later one, and then its own time counts.
    let answer = look(BEFORE, &[("75", 1_000, &[("xid 1943", named())])]);
    assert_eq!(heads(&both(&answer, &poll)).len(), 2);
    let poll = look(FIRST, &[("75", 60_000, &[unnamed()])]);
    assert_eq!(heads(&both(&answer, &poll)).len(), 1);
}

#[test]
fn several_that_have_the_lock_together_are_all_named_and_one_that_nobody_can_name_stays() {
    let poll = look(FIRST, &[("75", 40_000, &[("0", PreparedTransaction::NotTold)])]);
    let two: [(&str, PreparedTransaction); 2] = [("xid 1943", named()), ("xid 1950", named())];
    let judged = both(&poll, &look(LATER, &[("75", 100_000, &two)]));
    assert_eq!(
        heads(&judged).iter().map(|(id, _, looks)| (*id, *looks)).collect::<Vec<_>>(),
        [("xid 1943", 2), ("xid 1950", 2)]
    );
    let one_more = [("0", PreparedTransaction::OneOfSeveral), ("xid 1943", named())];
    let judged = both(&poll, &look(LATER, &[("75", 100_000, &one_more)]));
    let looks: Vec<_> = heads(&judged).iter().map(|(id, _, looks)| (*id, *looks)).collect();
    assert_eq!(looks, [("0", 1), ("xid 1943", 2)], "the later look tells the two apart");
}

/// PostgreSQL 13 doesn't say since when somebody waits for a lock. Nobody should look for two culprits because of that.
#[test]
fn an_answer_that_lists_a_transaction_with_and_without_a_name_says_that_they_can_be_the_same() {
    let reasons = |judged: &JudgedCase| {
        let reasons = judged.verdict.confidence.reasons.iter().filter_map(|said| said.source()).map(saved);
        reasons.filter(|reason| reason.contains("only showed that a prepared transaction")).collect::<Vec<_>>()
    };
    let unnamed: &[(&str, PreparedTransaction)] = &[("0", PreparedTransaction::NotTold)];
    let undated = |at, owners| {
        let mut read = look(at, &[("75", 1_000, owners)]);
        read.edges.iter_mut().for_each(|edge| edge.elapsed_ms = None);
        read
    };
    let poll = undated(FIRST, unnamed);
    let two: [(&str, PreparedTransaction); 2] = [("xid 1943", named()), ("xid 1950", PreparedTransaction::Ended)];
    let first = "One look only showed that a prepared transaction had the lock, and not which one. ";
    for (owners, end) in [
        (&two[..1], "It can be the same one as 'order-7'."),
        (&two[..], "It can be one of these: 'order-7' and xid 1950."),
    ] {
        let judged = both(&poll, &undated(LATER, owners));
        assert_eq!(judged.verdict.status, Status::ActorOnly);
        assert_eq!(heads(&judged).len(), owners.len() + 1);
        assert_eq!(reasons(&judged), [format!("{first}{end}")]);
    }
    assert!(reasons(&both(&poll, &undated(LATER, unnamed))).is_empty(), "nobody has a name");
    let known = look(LATER, &[("75", 100_000, &two[..1])]);
    let poll = look(FIRST, &[("75", 40_000, unnamed)]);
    assert!(reasons(&both(&poll, &known)).is_empty(), "it is known to be the same one");
    let apart = [("0", PreparedTransaction::OneOfSeveral), ("xid 1943", named())];
    assert!(reasons(&both(&poll, &look(LATER, &[("75", 100_000, &apart)]))).is_empty(), "one look lists both");
}

/// Two sessions can wait for two different ones.
#[test]
fn only_the_waits_that_a_later_look_explains_get_a_name() {
    let unnamed: &[(&str, PreparedTransaction)] = &[("0", PreparedTransaction::NotTold)];
    let poll = look(FIRST, &[("75", 40_000, unnamed), ("76", 40_000, unnamed)]);
    let judged = both(&poll, &look(LATER, &[("75", 100_000, &[("xid 1943", named())])]));
    let looks: Vec<_> = heads(&judged).iter().map(|(id, _, looks)| (*id, *looks)).collect();
    assert_eq!(looks, [("0", 1), ("xid 1943", 2)]);
    let behind = |id: &str| {
        let edges = judged.participants.edges.iter().filter(move |edge| edge.blocker_id() == Some(id));
        edges.map(|edge| edge.waiter.as_str()).collect::<Vec<_>>()
    };
    assert_eq!((behind("0"), behind("xid 1943")), (vec!["76"], vec!["75", "75"]));
}

#[test]
fn without_a_name_the_case_has_one_blocker_with_the_better_reason_and_says_what_is_known() {
    let known = |at, waited, known| look(at, &[("75", waited, &[("0", known)])]);
    let poll = known(FIRST, 40_000, PreparedTransaction::NotTold);
    let answer = known(LATER, 100_000, PreparedTransaction::OneOfSeveral);
    let several = DerivedUnseen::Prepared(PreparedTransaction::OneOfSeveral);
    for judged in [both(&poll, &answer), both(&answer, &poll)] {
        assert_eq!(heads(&judged), [("0", Some(&several), 2)]);
        assert_eq!(judged.verdict.status, Status::Unestablished);
        let reasons: Vec<_> = judged.verdict.confidence.reasons.iter().map(ToString::to_string).collect();
        assert_eq!(reasons[0], "A prepared transaction had the lock. Which one it was isn't known.");
        assert!(!reasons.iter().any(|reason| reason.contains("No reading shows who had the lock")), "{reasons:?}");
    }
}

#[test]
fn the_question_names_the_transaction_that_the_poll_identified_by_number() {
    let owner = |at, answer| look(at, &[("75", 100_000, &[("xid 1943", answer)])]);
    let poll = owner(FIRST, PreparedTransaction::NotAsked);
    let known = owner(LATER, named());
    let expected = DerivedUnseen::Prepared(named());
    for joined in [both(&poll, &known), both(&known, &poll)] {
        assert_eq!(heads(&joined), [("xid 1943", Some(&expected), 2)]);
        assert_eq!(joined.verdict.status, Status::ActorOnly);
    }
    let different = look(LATER, &[("75", 100_000, &[("xid 2000", named())])]);
    let unknown = DerivedUnseen::Prepared(PreparedTransaction::NotAsked);
    assert_eq!(heads(&both(&poll, &different)), [("xid 1943", Some(&unknown), 1), ("xid 2000", Some(&expected), 1)]);
}

#[test]
fn conflicting_names_for_one_transaction_never_give_an_operator_a_command_to_end_it() {
    let first = look(FIRST, &[("75", 40_000, &[("xid 1943", named())])]);
    let other = PreparedTransaction::named("'order-8'".into(), ["END WELL", "END BADLY"]);
    let second = look(LATER, &[("75", 100_000, &[("xid 1943", other)])]);
    let uncertain = DerivedUnseen::Prepared(PreparedTransaction::OneOfSeveral);
    for joined in [both(&first, &second), both(&second, &first)] {
        assert_eq!(heads(&joined), [("xid 1943", Some(&uncertain), 2)]);
        let repeated = both(&joined.participants, &first);
        assert_eq!(heads(&repeated), [("xid 1943", Some(&uncertain), 2)]);
    }
}
