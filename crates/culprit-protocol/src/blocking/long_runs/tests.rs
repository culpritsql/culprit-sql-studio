use super::*;
use culprit_model::NativeActivityIdentity;

fn long_request() -> LongRequest {
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "first".into() };
    LongRequest {
        request: ActivityKey { session: named("42"), request: Some(named("0")), transaction: None },
        keys: vec![],
        longest_ms: Counter::new(90_000),
        locked_ms: Counter::new(60_000),
        seen_at: UtcInstant::parse("2026-11-13T10:00:00Z").unwrap(),
        usual: None,
        always_in: None,
    }
}

/// Otherwise an incident says that a request always waited for the same, although no poll saw that, or that it waited for
/// longer than it ran.
#[test]
fn a_remembered_request_waited_no_longer_than_it_ran_and_every_wait_was_seen() {
    let request = long_request();
    assert!(request.is_valid());
    assert!(!LongRequest { locked_ms: Counter::new(90_001), ..request.clone() }.is_valid());
    for (wait_type, polls, is_valid) in [("LOCK", 1, true), ("LOCK", 0, false), ("", 1, false), ("", 0, false)] {
        let always_in = Some(SameWait { wait_type: wait_type.into(), polls });
        let remembered = LongRequest { always_in, ..request.clone() };
        assert_eq!(remembered.is_valid(), is_valid, "{wait_type:?} in {polls} polls");
    }
}
