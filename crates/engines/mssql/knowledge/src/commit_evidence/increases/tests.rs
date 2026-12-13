use super::{Allocation, Point, allocation_before, bracket, owner_matches, unique_nearest};
use culprit_model::identity::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{
    Counter,
    identity::{CaptureIdentity, CaptureRevision},
    time::parse_utc_instant,
};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

#[test]
fn a_tie_at_the_nearest_boundary_never_exposes_an_older_point() {
    for values in [[4, 1, 1], [1, 4, 1], [1, 1, 4]] {
        assert_eq!(unique_nearest(values.into_iter(), |point| Some(*point)), None);
    }
    for values in [[4, 4, 1], [4, 1, 4], [1, 4, 4]] {
        assert_eq!(unique_nearest(values.into_iter(), |point| Some(*point)), Some(1));
    }
}

fn context() -> NativeReadContext {
    let mut identity =
        DatabaseIdentity::server(crate::ID, "sample", "fixture.invalid", 1433, Some("original-database".into()));
    identity.incarnation = Some("controlled-original-database-generation".into());
    let member = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("original-machine"),
        native: NativeIdentity::new("original-instance"),
    };
    NativeReadContext {
        target: identity.into(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("original-process".into()) },
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:00.5Z".into(),
        database_writable: None,
    }
}

fn capture(name: &str) -> DiagnosticCaptureRef {
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: name.into(),
            revision: Some(CaptureRevision {
                outbox_id: "example".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        source_scope_id: "1".repeat(64),
        manifest_sha256: "a".repeat(64),
    };
    assert!(capture.is_valid());
    capture
}

fn point<'a>(capture: &'a DiagnosticCaptureRef, at: &str, bytes: u64) -> Point<'a, Allocation> {
    Point {
        capture,
        context: NativeReadContext { observed_from: at.into(), observed_until: at.into(), ..context() },
        bytes: Counter::new(bytes),
        value: Allocation { observed_at: at.into(), database_id: "12".into() },
    }
}

#[test]
fn allocation_growth_uses_the_exact_nearest_pair_and_never_skips_a_decrease() {
    let older = capture("older");
    let last = capture("last");
    let first = capture("first");
    let early = point(&older, "2020-01-01T11:59:30Z", 1);
    let mut before = point(&last, "2020-01-01T11:59:59Z", 9_007_199_254_740_992);
    let after = point(&first, "2020-01-01T12:00:01Z", 9_007_199_254_740_993);
    let at = parse_utc_instant("2020-01-01T12:00:00Z").unwrap();
    let pair = bracket(&[(0, &after), (1, &early), (2, &before)], at, allocation_before).unwrap();
    assert_eq!(pair.bytes, "1");
    assert_eq!(pair.before.capture, &last);
    assert_eq!(pair.after.capture, &first);
    before.bytes = Counter::new(9_007_199_254_740_994);
    assert!(bracket(&[(0, &early), (1, &before), (2, &after)], at, allocation_before).is_none());
    before.bytes = after.bytes;
    assert!(bracket(&[(0, &before), (1, &after)], at, allocation_before).is_none());
}

#[test]
fn endpoint_owner_policy_preserves_unknown_or_changed_role_without_granting_native_admission() {
    let before = context();
    let mut after = before.clone();
    after.observed_from = "2020-01-01T12:00:01Z".into();
    after.observed_until = after.observed_from.clone();
    assert!(before.has_qualified_local_owner());
    assert!(owner_matches(&before, &after));
    assert!(!after.matches_earlier_scope(&before), "quantity policy cannot become native role/admission proof");
    let mut known_before = before.clone();
    known_before.database_writable = Some(true);
    after.database_writable = Some(false);
    assert!(owner_matches(&known_before, &after));
    assert!(!after.matches_earlier_scope(&known_before));
    let mut unidentified = after.clone();
    let CollectionTarget::Database(database) = &mut unidentified.target else { panic!() };
    database.incarnation = None;
    assert!(!owner_matches(&known_before, &unidentified), "route labels cannot replace an original incarnation");
    after.partition = SourcePartition::Target;
    assert!(!owner_matches(&known_before, &after));
}
