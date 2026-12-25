use super::seen_in_hour;
use culprit_model::{
    CaptureIdentity, Counter, NativeIdentity, UtcInstant,
    plan::digest,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    DiagnosticCaptureRef,
    blocking::{SeenWait, SeenWaits},
};

fn page(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) }
}

fn wait(at: &str, longest: Option<u64>) -> SeenWait {
    SeenWait {
        at: UtcInstant::parse(at).unwrap(),
        capture: DiagnosticCaptureRef {
            capture: CaptureIdentity { observation_id: at.into(), revision: None },
            manifest_sha256: digest(at.as_bytes()),
            source_scope_id: digest(b"source"),
        },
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
