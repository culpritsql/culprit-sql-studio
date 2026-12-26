use super::*;
use culprit_collector::service::CLOCK_MOVED_BACK;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionBudget, CollectionSubject};

#[test]
fn a_pending_request_cannot_resume_under_a_different_subject() {
    let (pending, _) = request(&schedule(), &CollectionSubject::Database, &Checkpoint::default(), now()).unwrap();
    let checkpoint = Checkpoint { pending: Some(pending), ..Default::default() };
    let subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_model::EngineId::from_static("mssql"),
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("logical-server"),
            native: NativeIdentity::new("pool"),
        },
    };
    assert!(request(&schedule(), &subject, &checkpoint, now()).is_err());

    let (pending, _) = request(&schedule(), &subject, &Checkpoint::default(), now()).unwrap();
    assert_eq!(pending.subject, subject);
    let checkpoint = Checkpoint { pending: Some(pending.clone()), ..Default::default() };
    let (retry, _) = request(&schedule(), &subject, &checkpoint, now() + TimeDelta::hours(1)).unwrap();
    assert_eq!(pending, retry);
    let mut another_pool = subject;
    let CollectionSubject::Shared { resource } = &mut another_pool else { unreachable!() };
    resource.namespace = NativeIdentity::new("another-logical-server");
    assert!(request(&schedule(), &another_pool, &checkpoint, now()).is_err());
}
fn schedule() -> FleetSchedule {
    FleetSchedule {
        id: "resources".into(),
        every_seconds: 60,
        jitter_seconds: 0,
        collection: ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 },
        budget: CollectionBudget::default(),
    }
}
fn now() -> DateTime<Utc> {
    parse_time("2026-11-10T12:00:00Z").unwrap()
}
#[test]
fn fresh_resource_windows_lag_publication_and_join_the_previous_checkpoint() {
    let mut schedule = schedule();
    let request_at =
        |checkpoint, at| request(&schedule, &CollectionSubject::Database, checkpoint, at).unwrap().0.bounds().unwrap();
    let initial = Checkpoint::default();
    let (from, until) = request_at(&initial, now());
    assert_eq!(until, now() - TimeDelta::seconds(60));
    assert_eq!(from, until - TimeDelta::seconds(330));
    let checkpoint = Checkpoint { last_until: Some(until.to_rfc3339()), ..Default::default() };
    let (next, end) = request_at(&checkpoint, now() + TimeDelta::seconds(60));
    assert_eq!(next, until - TimeDelta::seconds(30));
    assert_eq!(end, now());

    schedule.collection = ScheduledCollection::DeadlockHistory { window_seconds: 300, overlap_seconds: 0 };
    let (deadlocks, _) = request(&schedule, &CollectionSubject::Database, &Checkpoint::default(), now()).unwrap();
    assert_eq!(deadlocks.bounds().unwrap().1, now() - EVENT_PUBLICATION_MARGIN);
}

#[test]
fn rolling_windows_retain_overlap_and_backfill_a_bounded_oldest_window() {
    let checkpoint = Checkpoint { last_until: Some("2026-11-10T11:00:00Z".into()), ..Default::default() };
    let (request, gap) = request(&schedule(), &CollectionSubject::Database, &checkpoint, now()).unwrap();
    assert_eq!(
        request.selection,
        CollectionSelection::ResourceHistory {
            from: "2026-11-10T10:59:30+00:00".into(),
            until: "2026-11-10T11:05:00+00:00".into()
        }
    );
    assert!(gap.is_none());
}
#[test]
fn expired_backfill_is_an_explicit_gap_and_a_failed_window_is_never_silently_skipped() {
    let mut checkpoint = Checkpoint { last_until: Some("2026-10-01T00:00:00Z".into()), ..Default::default() };
    let (pending, gap) = request(&schedule(), &CollectionSubject::Database, &checkpoint, now()).unwrap();
    assert!(gap.is_some());
    pending.validate().unwrap();
    checkpoint.pending = Some(pending.clone());
    checkpoint.pending_gap = gap.clone();
    let (retry, retry_gap) =
        request(&schedule(), &CollectionSubject::Database, &checkpoint, now() + TimeDelta::hours(1)).unwrap();
    assert_eq!(retry, pending);
    assert_eq!(retry_gap, gap);
}
#[test]
fn clock_rollback_and_invalid_saved_times_never_move_a_confirmed_cursor_backwards() {
    for (at, locator) in [("2026-11-11T00:00:00Z", Some(CLOCK_MOVED_BACK)), ("bad", None)] {
        let checkpoint = Checkpoint { last_until: Some(at.into()), ..Default::default() };
        let error = request(&schedule(), &CollectionSubject::Database, &checkpoint, now()).unwrap_err();
        let rule = error.diagnostic().and_then(|diagnostic| diagnostic.code_rule());
        assert_eq!(rule.as_ref().map(|rule| rule.as_str()), locator);
    }
}

#[test]
fn a_saved_request_keeps_its_window_and_cannot_relax_the_configured_budget() {
    // Its period is shorter by now. A whole day is the most that any request may ask for.
    for (from, fits) in [("2026-11-09T12:00:00Z", true), ("2026-11-09T11:59:59Z", false)] {
        let (mut pending, _) =
            request(&schedule(), &CollectionSubject::Database, &Checkpoint::default(), now()).unwrap();
        pending.selection =
            CollectionSelection::ResourceHistory { from: from.into(), until: "2026-11-10T12:00:00Z".into() };
        let checkpoint = Checkpoint { pending: Some(pending.clone()), ..Default::default() };
        let resumed = request(&schedule(), &CollectionSubject::Database, &checkpoint, now());
        assert_eq!(resumed.ok().map(|(request, _)| request), fits.then_some(pending));
    }
    let (mut pending, _) = request(&schedule(), &CollectionSubject::Database, &Checkpoint::default(), now()).unwrap();
    pending.budget.total_timeout_ms += 1;
    let checkpoint = Checkpoint { pending: Some(pending), ..Default::default() };
    assert!(request(&schedule(), &CollectionSubject::Database, &checkpoint, now()).is_err());
}
