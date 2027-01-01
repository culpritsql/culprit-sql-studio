use super::*;
use crate::blocking::{
    made_up_engine::{Point, request, waits_on},
    watched,
};
use culprit_model::Counter;
use culprit_protocol::SourcePartition;

fn at(minute: i64, second: i64) -> UtcInstant {
    UtcInstant::parse(&format!("2026-12-26T07:{minute:02}:{second:02}Z")).unwrap()
}

fn poll(before: Option<&PollWatch>, minute: i64) -> PollWatch {
    watched(before, (&SourcePartition::Target, &"5".repeat(64)), &at(minute, 0), true)
}

fn waiter(id: &str) -> Point {
    let mut row = request(id);
    waits_on(&mut row, vec![]);
    row
}

/// It waits, and the server doesn't say whether for a lock.
fn unclear(id: &str) -> Point {
    Point { waiting_on_lock: None, ..waiter(id) }
}

fn case<'a>(id: char, waiting: Vec<&'a Point>, at_least: Option<u32>) -> LockCase<'a, Point> {
    let counted = at_least.map(|at_least| CountedWaiters { at_least, longest_ms: Some(Counter::new(2_000)) });
    LockCase { id: id.to_string().repeat(64), first_seen_at: at(0, 0), waiting, counted }
}

/// The session was sampled from the first of these moments to the second.
fn sampled(session: &str, from: UtcInstant, until: UtcInstant) -> SampledWait {
    SampledWait { session: Some(session.into()), from, until, can_be_unnamed: false }
}

/// The case that speaks for a wait alone.
fn of_one(watch: &PollWatch, wait: SampledWait) -> Option<CaseLink> {
    case_of(watch, &[Some(wait)])
}

/// The case that speaks for each of these sessions, and whether a poll named them.
fn spoken(watch: &PollWatch) -> Vec<(&str, char, bool)> {
    let known = watch.spoken_for.iter();
    known
        .map(|one| {
            (one.request.session.id.as_str(), one.case.id.chars().next().unwrap(), one.case.known_by == KnownBy::Name)
        })
        .collect()
}

#[test]
fn a_case_speaks_for_the_wait_that_a_poll_saw_between_two_samples() {
    let row = waiter("60");
    let mut watch = poll(None, 10);
    speak_for(&mut watch, &[case('a', vec![&row], None)], [&row]);
    assert!(watch.is_valid());
    let of = |session: &str, from, until| of_one(&watch, sampled(session, from, until)).map(|case| case.id);
    let ours = Some("a".repeat(64));
    assert_eq!(of("60", at(8, 0), at(12, 0)), ours);
    assert_eq!((of("60", at(10, 0), at(12, 0)), of("60", at(8, 0), at(10, 0))), (ours.clone(), ours));
    assert_eq!(of("60", at(10, 1), at(12, 0)), None, "it waited for something else later");
    assert_eq!(of("60", at(8, 0), at(9, 59)), None, "it waited for something else before");
    assert_eq!(of("61", at(8, 0), at(12, 0)), None, "that is another session");
}

#[test]
fn a_wait_that_goes_on_is_known_from_the_first_poll_to_the_last_one_that_saw_it() {
    let row = waiter("60");
    let mut first = poll(None, 1);
    speak_for(&mut first, &[case('a', vec![&row], None)], [&row]);
    let mut second = poll(Some(&first), 4);
    speak_for(&mut second, &[case('b', vec![&row], None)], [&row]);
    let [one] = second.spoken_for.as_slice() else { panic!("one request is one entry") };
    assert_eq!((&one.from, &one.until), (&at(1, 0), &at(4, 0)));
    assert_eq!(spoken(&second), [("60", 'b', true)]);
    assert!(of_one(&second, sampled("60", at(2, 0), at(3, 0))).is_some());

    // Another request of the same session is another wait.
    let mut next = waiter("60");
    next.key.request.as_mut().unwrap().generation = "later".into();
    let mut third = poll(Some(&second), 7);
    speak_for(&mut third, &[case('c', vec![&next], None)], [&next]);
    assert_eq!(spoken(&third), [("60", 'b', true), ("60", 'c', true)]);
    let newest = of_one(&third, sampled("60", at(0, 0), at(9, 0))).unwrap();
    assert_eq!(newest.id, "c".repeat(64));
}

#[test]
fn an_entry_goes_when_no_late_read_can_ask_for_it_any_more() {
    let row = waiter("60");
    let mut watch = poll(None, 0);
    speak_for(&mut watch, &[case('a', vec![&row], None)], [&row]);
    assert_eq!(poll(Some(&watch), 14).spoken_for.len(), 1);
    assert_eq!(poll(Some(&watch), 15).spoken_for.len(), 0);
}

#[test]
fn a_waiter_that_the_server_only_counted_can_be_any_that_waits_for_something_unknown() {
    let named = waiter("60");
    let rows = [waiter("60"), unclear("61"), unclear("62"), waiter("63"), Point { wait: None, ..unclear("64") }];
    let told = |cases: &[LockCase<'_, Point>]| {
        let mut watch = poll(None, 1);
        speak_for(&mut watch, cases, &rows);
        spoken(&watch).into_iter().map(|(id, case, named)| (id.to_owned(), case, named)).collect::<Vec<_>>()
    };
    let only = |id: &str, case| (id.to_owned(), case, true);
    let maybe = |id: &str, case| (id.to_owned(), case, false);
    assert_eq!(
        told(&[case('a', vec![&named], Some(3))]),
        [only("60", 'a'), maybe("61", 'a'), maybe("62", 'a')],
        "whoever waits for a lock without a case, or for nothing, isn't among them"
    );
    assert_eq!(told(&[case('a', vec![&named], Some(2))]), [only("60", 'a')], "one of two waits for something else");
    assert_eq!(told(&[case('a', vec![&named], Some(1))]), [only("60", 'a')], "nobody is missing");
    assert_eq!(told(&[case('a', vec![&named], None)]), [only("60", 'a')], "the server counted nobody");
    let two = [case('a', vec![&named], Some(3)), case('b', vec![], Some(2))];
    assert_eq!(told(&two), [only("60", 'a')], "nobody knows which of the two locks it is");
    let complete = [case('a', vec![&named], Some(1)), case('b', vec![], Some(2))];
    assert_eq!(told(&complete), [only("60", 'a'), maybe("61", 'b'), maybe("62", 'b')]);
}

#[test]
fn a_counted_wait_only_speaks_for_a_statement_that_can_wait_without_a_name() {
    let row = unclear("61");
    let mut watch = poll(None, 1);
    speak_for(&mut watch, &[case('a', vec![], Some(1))], [&row]);
    let wait = sampled("61", at(0, 0), at(2, 0));
    assert_eq!(of_one(&watch, wait.clone()), None);
    let counted = of_one(&watch, SampledWait { can_be_unnamed: true, ..wait }).unwrap();
    assert_eq!(counted.known_by, KnownBy::Count);

    // The next poll names it, and a later one only counts again. What is known stays known.
    let named = waiter("61");
    speak_for(&mut watch, &[case('b', vec![&named], None)], [&named]);
    assert_eq!(spoken(&watch), [("61", 'b', true)]);
    speak_for(&mut watch, &[case('a', vec![], Some(1))], [&row]);
    assert_eq!(spoken(&watch), [("61", 'b', true)]);
}

#[test]
fn those_of_earlier_polls_make_room_and_nobody_of_this_poll_does() {
    let rows: Vec<Point> = (0..=MAX_SPOKEN_FOR).map(|id| waiter(&format!("s{id}"))).collect();
    let mut watch = poll(None, 1);
    speak_for(&mut watch, &[case('a', rows.iter().collect(), None)], &rows);
    assert_eq!(watch.spoken_for.len(), MAX_SPOKEN_FOR);
    assert!(
        watch.is_valid() && !spoken(&watch).contains(&(format!("s{MAX_SPOKEN_FOR}").as_str(), 'a', true)),
        "it waited least"
    );
    let mut next = poll(Some(&watch), 4);
    speak_for(&mut next, &[case('b', vec![&rows[MAX_SPOKEN_FOR]], None)], &rows);
    assert_eq!(next.spoken_for.len(), MAX_SPOKEN_FOR);
    assert_eq!(spoken(&next).last().unwrap().1, 'b');
}

#[test]
fn a_group_of_waits_is_explained_only_if_the_polls_explain_each_of_them() {
    let rows = ["60", "61", "62"].map(waiter);
    let mut watch = poll(None, 1);
    speak_for(&mut watch, &[case('a', vec![&rows[0]], None), case('b', vec![&rows[1], &rows[2]], None)], &rows);
    let of = |sessions: &[&str]| {
        let waits: Vec<_> = sessions.iter().map(|session| Some(sampled(session, at(0, 0), at(2, 0)))).collect();
        case_of(&watch, &waits).map(|case| case.id.chars().next().unwrap())
    };
    assert_eq!((of(&["60"]), of(&["61", "62"])), (Some('a'), Some('b')));
    assert_eq!(of(&["60", "61", "62"]), Some('b'), "most of them wait there");
    assert_eq!(of(&["60", "61", "62", "63"]), None, "one of them waits for something else");
    assert_eq!(of(&[]), None, "no row is a sample");
    let known = sampled("60", at(0, 0), at(2, 0));
    assert_eq!(case_of(&watch, &[Some(known.clone()), None]), None, "no poll can explain the second one");
    assert_eq!(of_one(&watch, SampledWait { session: None, ..known }), None, "nobody knows whose wait it is");
}

#[test]
fn a_wait_that_found_no_place_can_belong_to_the_lock_for_which_so_many_wait() {
    let rows: Vec<Point> = (0..MAX_SPOKEN_FOR).map(|id| waiter(&format!("s{id}"))).collect();
    let after = |waiting: &[Point]| {
        let mut watch = poll(None, 10);
        speak_for(&mut watch, &[case('a', waiting.iter().collect(), None)], waiting);
        watch
    };
    let (full, not_full) = (after(&rows), after(&rows[1..]));
    let another = || sampled("another", at(9, 0), at(11, 0));
    let link = |known_by| Some(CaseLink { id: "a".repeat(64), first_seen_at: at(0, 0), known_by });
    assert_eq!(of_one(&full, another()), link(KnownBy::Crowd));
    assert_eq!(of_one(&full, SampledWait { session: None, ..another() }), link(KnownBy::Crowd));
    assert_eq!(of_one(&not_full, another()), None, "it would have found a place");
    assert_eq!(of_one(&full, sampled("another", at(10, 1), at(12, 0))), None, "nobody waited for a lock then");
    assert_eq!(of_one(&full, sampled("s1", at(9, 0), at(11, 0))), link(KnownBy::Name));
    let both = [Some(sampled("s1", at(9, 0), at(11, 0))), Some(another())];
    assert_eq!(case_of(&full, &both), link(KnownBy::Crowd), "not all of them are sure");
}

/// The list also keeps those of the last minutes. They would have made room.
#[test]
fn a_full_list_is_a_crowd_only_if_all_of_them_waited_at_one_moment() {
    let rows: Vec<Point> = (0..MAX_SPOKEN_FOR).map(|id| waiter(&format!("s{id}"))).collect();
    let (one, others) = rows.split_first().unwrap();
    let mut before = poll(None, 0);
    speak_for(&mut before, &[case('a', others.iter().collect(), None)], others);
    let mut watch = poll(Some(&before), 10);
    speak_for(&mut watch, &[case('b', vec![one], None)], [one]);
    assert_eq!(watch.spoken_for.len(), MAX_SPOKEN_FOR);
    for from in [at(9, 0), at(0, 0)] {
        assert_eq!(of_one(&watch, sampled("another", from, at(11, 0))), None, "a poll had places left for it");
    }
}

#[test]
fn a_crowd_belongs_to_the_lock_for_which_most_of_it_waited() {
    let rows: Vec<Point> = (0..MAX_SPOKEN_FOR).map(|id| waiter(&format!("s{id}"))).collect();
    let (many, few) = rows.split_at(40);
    for cases in [[('a', many), ('b', few)], [('b', few), ('a', many)]] {
        let mut watch = poll(None, 10);
        speak_for(&mut watch, &cases.map(|(id, waiting)| case(id, waiting.iter().collect(), None)), &rows);
        let found = of_one(&watch, sampled("another", at(9, 0), at(11, 0))).unwrap();
        assert_eq!((found.id, found.known_by), ("a".repeat(64), KnownBy::Crowd));
    }
}

#[test]
fn an_incident_says_what_is_known_of_the_other_one() {
    let link = |known_by| CaseLink { id: "a".repeat(64), first_seen_at: at(1, 0), known_by };
    assert_eq!(
        goes_on_in(&link(KnownBy::Name)).render(),
        "This was a wait for a lock. The incident that was first seen at 2026-12-26T07:01:00Z follows that lock and those \
         who wait for it."
    );
    assert_eq!(
        goes_on_in(&link(KnownBy::Count)).render(),
        "This was probably a wait for a lock. The server counted more statements that wait for it than it could name. The \
         incident that was first seen at 2026-12-26T07:01:00Z follows that lock."
    );
    assert_eq!(
        goes_on_in(&link(KnownBy::Crowd)).render(),
        "This was probably a wait for a lock. At least 64 requests waited for one at that time, and Culprit remembers no more \
         of them. The incident that was first seen at 2026-12-26T07:01:00Z follows the lock for which most of them waited."
    );
}
