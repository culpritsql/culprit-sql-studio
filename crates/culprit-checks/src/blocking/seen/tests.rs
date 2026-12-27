use super::{MAX_OF_A_POLL, seen_in_hour, short_waits};
use crate::blocking::{
    SeenAt, SharedWait,
    made_up_engine::{ENGINE, Point, index, receipt, request, session_owner, waits_on},
};
use culprit_model::{
    CaptureIdentity, Counter, NativeIdentity, UtcInstant,
    plan::digest,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    DiagnosticCaptureRef,
    activity::CountedWaiters,
    blocking::{SeenWait, SeenWaits, ShortWait},
};

fn page(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) }
}

fn capture(at: &str) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: at.into(), revision: None },
        manifest_sha256: digest(at.as_bytes()).into(),
        source_scope_id: digest(b"source"),
    }
}

fn wait(at: &str, longest: Option<u64>) -> SeenWait {
    SeenWait {
        at: UtcInstant::parse(at).unwrap(),
        capture: capture(at),
        waiting: 1,
        longest: longest.map(Counter::new),
        taken: Default::default(),
    }
}

fn hour_of(waits: &[(&str, Option<u64>)]) -> SeenWaits {
    let seen = waits
        .iter()
        .fold(None, |page_so_far, (at, longest)| seen_in_hour(page_so_far, Some(&page("1:2")), wait(at, *longest)));
    seen.unwrap()
}

fn kept(page: &SeenWaits) -> Vec<Option<u64>> {
    page.kept.iter().map(|wait| wait.longest.map(Counter::get)).collect()
}

#[test]
fn the_longest_waits_of_an_hour_are_kept_and_the_others_counted() {
    let waits = [
        ("2026-11-13T11:05:00Z", Some(40)),
        ("2026-11-13T11:06:00Z", None),
        ("2026-11-13T11:07:00Z", Some(700)),
        ("2026-11-13T11:08:00Z", Some(90)),
        ("2026-11-13T11:09:00Z", Some(300)),
    ];
    let all = hour_of(&waits);
    assert_eq!(all.hour, UtcInstant::parse("2026-11-13T11:00:00Z").unwrap());
    assert_eq!(kept(&all), [Some(700), Some(300), Some(90)]);
    assert_eq!((all.others, all.longest_other), (2, Some(Counter::new(40))));

    let three = hour_of(&waits[..3]);
    assert_eq!(kept(&three), [Some(700), Some(40), None], "a time that nobody measured comes last");
    assert_eq!((three.others, three.longest_other), (0, None));
}

#[test]
fn a_poll_that_is_analyzed_again_counts_once() {
    let once = hour_of(&[("2026-11-13T11:05:00Z", Some(40))]);
    let again = seen_in_hour(Some(once.clone()), Some(&page("1:2")), wait("2026-11-13T11:05:00Z", Some(40)));
    assert_eq!(again, Some(once));
}

#[test]
fn another_hour_or_another_thing_starts_anew() {
    let earlier = hour_of(&[("2026-11-13T11:59:59Z", Some(40))]);
    let next = |thing: Option<&ObservedWaitResource>, at| {
        seen_in_hour(Some(earlier.clone()), thing, wait(at, Some(7))).unwrap()
    };
    let same = page("1:2");
    assert_eq!(kept(&next(Some(&same), "2026-11-13T11:59:59.5Z")), [Some(40), Some(7)]);
    assert_eq!(kept(&next(Some(&same), "2026-11-13T12:00:00Z")), [Some(7)]);
    assert_eq!(kept(&next(Some(&page("1:3")), "2026-11-13T11:59:59.5Z")), [Some(7)]);
    assert_eq!(kept(&next(None, "2026-11-13T11:59:59.5Z")), [Some(7)]);
}

const POLL: &str = "2026-11-13T11:05:00Z";

/// Waits for a lock for so long, behind session 51 if somebody is known.
fn behind(id: &str, waited_ms: u64, known: bool) -> Point {
    let mut row = request(id);
    waits_on(&mut row, known.then(|| session_owner(&request::<std::convert::Infallible>("51"))).into_iter().collect());
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(waited_ms));
    row
}

/// What stays of a poll that saw each of these sessions wait by itself.
fn of_a_poll(rows: &[Point]) -> Vec<ShortWait> {
    of_a_counted_poll(rows, None)
}

/// As `of_a_poll`, but the server also counted who waits for the same thing as each of them.
fn of_a_counted_poll(rows: &[Point], counted: Option<CountedWaiters>) -> Vec<ShortWait> {
    let index = index(rows);
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts = rows.iter().zip(&receipts).map(|(row, receipt)| (row.key.clone(), receipt)).collect();
    let seen = SeenAt::new(&index, &receipts, POLL, true);
    let waits: Vec<_> = rows
        .iter()
        .filter(|row| row.wait.is_some())
        .map(|row| SharedWait { wait: (), shown_by: row, waiting: vec![row], counted })
        .collect();
    short_waits(&seen, &waits, &capture(POLL), &UtcInstant::parse(POLL).unwrap(), &ENGINE).unwrap()
}

/// The request that a kept wait is about comes first. Everybody else who waits for the same session is in it too.
fn who_waited(short: &[ShortWait]) -> Vec<&str> {
    short.iter().map(|one| one.wait.taken.entries[0].id()).collect()
}

#[test]
fn a_poll_keeps_its_longest_lock_waits_with_who_caused_them() {
    let mut rows = vec![request("51")];
    rows.extend([("60", 5), ("61", 90), ("62", 40), ("63", 70), ("64", 20)].map(|(id, ms)| behind(id, ms, true)));
    let short = of_a_poll(&rows);
    assert_eq!(who_waited(&short), ["61", "63", "62", "64"]);
    assert_eq!(short.len(), MAX_OF_A_POLL);
    let longest = &short[0].wait;
    assert_eq!((longest.waiting, longest.longest, longest.at.as_str()), (1, Some(Counter::new(90)), POLL));
    assert_eq!(longest.taken.edges[0].blocker_id(), Some("51"));
    assert_eq!(longest.capture, capture(POLL));
}

#[test]
fn a_kept_wait_says_how_many_waited_if_the_server_counted_more_than_it_named() {
    let rows = [request("51"), behind("60", 80, true)];
    let of = |at_least, longest_ms: Option<u64>| {
        let counted = CountedWaiters { at_least, longest_ms: longest_ms.map(Counter::new) };
        let short = of_a_counted_poll(&rows, Some(counted));
        (short[0].wait.waiting, short[0].wait.longest)
    };
    assert_eq!(of(5, Some(120)), (5, Some(Counter::new(120))));
    assert_eq!(of(0, None), (1, Some(Counter::new(80))), "the one that the poll saw did wait");
}

#[test]
fn a_wait_for_something_else_or_without_anybody_behind_it_isnt_kept() {
    let mut on_a_page = behind("61", 90, true);
    on_a_page.waiting_on_lock = Some(false);
    let rows = [request("51"), behind("60", 80, false), on_a_page, behind("62", 10, true)];
    assert_eq!(who_waited(&of_a_poll(&rows)), ["62"]);
}
