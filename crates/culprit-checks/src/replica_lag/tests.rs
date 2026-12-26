use culprit_check_kit::{
    Check,
    test_support::{ScanFixture, profile::PROFILE},
};
use culprit_model::{Profile, finding::Finding, profile::ReportingProfile};

use super::*;

static KEEPS_LOG_FOR_SLOTS: Profile = Profile {
    reporting: &ReportingProfile { replica_lag_kind: ReplicaLagKind::WalSlots, ..*PROFILE.reporting },
    ..PROFILE
};

fn inspect(_: &str) -> culprit_model::AdviceSql {
    let mut statement = culprit_model::AdviceSql::builder();
    statement.number(7);
    statement.build()
}

/// Runs the check once: without the delay the bytes decide, and these scans lie between the two answers.
fn reported(profile: &'static Profile, copy: Replica) -> Vec<Finding> {
    reported_where(profile, copy, None)
}

fn reported_where(
    profile: &'static Profile,
    copy: Replica,
    measures_seconds: Option<fn(&ServerInfo) -> bool>,
) -> Vec<Finding> {
    let scan = ScanFixture::of(profile).pressure(|pressure| pressure.replicas.push(copy)).admit();
    let advice = NativeAdvice {
        stopped: (profile.reporting.replica_lag_kind != ReplicaLagKind::WalSlots).then_some(|| "Its own fix.".into()),
        inspect_slot: Some(inspect),
        measures_seconds,
    };
    ReplicaLagDiagnosis::bind(scan.engine(), advice).run(&scan.scan()).unwrap().listed
}

fn replica(role: ReplicaRole, change: impl FnOnce(&mut Replica)) -> Vec<Finding> {
    let mut copy = Replica::new("copy", role);
    change(&mut copy);
    reported(&PROFILE, copy)
}

fn only(found: Vec<Finding>) -> Finding {
    let Ok([finding]) = <[_; 1]>::try_from(found) else { panic!("one copy") };
    finding
}

fn severity(found: &[Finding]) -> Option<Severity> {
    found.first().map(|finding| finding.severity)
}

#[test]
fn a_copy_is_behind_from_half_a_minute_or_a_gigabyte() {
    let behind = |seconds: Option<f64>, bytes: Option<f64>, delay: Option<f64>| {
        severity(&replica(ReplicaRole::Replica, |copy| {
            (copy.lag_seconds, copy.lag_bytes, copy.delay_seconds) = (seconds, bytes, delay);
        }))
    };
    use Severity::{High, Medium};
    assert_eq!(behind(None, None, None), None);
    assert_eq!(behind(Some(29.9), None, None), None);
    assert_eq!(behind(Some(30.0), None, None), Some(Medium));
    assert_eq!(behind(Some(599.0), None, None), Some(Medium));
    assert_eq!(behind(Some(600.0), None, None), Some(High));
    assert_eq!(behind(None, Some(FAR_BEHIND), None), Some(Medium));
    assert_eq!(behind(None, Some(FAR_BEHIND - 1.0), None), None);
    // Nothing waits when no time has passed, and a delay asked for keeps log on purpose.
    assert_eq!(behind(Some(0.0), Some(FAR_BEHIND), None), None);
    assert_eq!(behind(Some(0.1), Some(FAR_BEHIND), None), Some(Medium));
    assert_eq!(behind(None, Some(FAR_BEHIND), Some(3_600.0)), None);
    assert_eq!(behind(Some(30.0), Some(FAR_BEHIND), Some(3_600.0)), Some(Medium));
}

/// Bytes are a measurement of their own where the engine has no seconds. Where it has, without them the copy may be
/// up to date.
#[test]
fn a_copy_is_graded_low_without_the_seconds_its_engine_measures() {
    let late = |measures, role, seconds| {
        let mut copy = Replica::new("copy", role);
        (copy.lag_seconds, copy.lag_bytes) = (seconds, Some(FAR_BEHIND));
        severity(&reported_where(&PROFILE, copy, measures))
    };
    use Severity::{High, Low, Medium};
    assert_eq!(late(None, ReplicaRole::Replica, None), Some(Medium));
    assert_eq!(late(Some(|_| false), ReplicaRole::Replica, None), Some(Medium));
    assert_eq!(late(Some(|_| true), ReplicaRole::Replica, None), Some(Low));
    assert_eq!(late(Some(|_| true), ReplicaRole::Replica, Some(600.0)), Some(High));
    // Nobody tells a copy its own seconds.
    assert_eq!(late(Some(|_| true), ReplicaRole::ThisServer, None), Some(Medium));
}

/// Another database's consumer isn't reported at all, so a copy that may be one never alarms.
#[test]
fn a_copy_is_graded_low_until_it_is_known_whose_it_is() {
    let late = |profile, logical, database: Option<&str>| {
        let mut copy = Replica::new("copy", ReplicaRole::Replica);
        (copy.lag_seconds, copy.logical, copy.database) = (Some(600.0), logical, database.map(Into::into));
        severity(&reported(profile, copy))
    };
    use Severity::{High, Low};
    assert_eq!(late(&KEEPS_LOG_FOR_SLOTS, Some(false), None), Some(High));
    assert_eq!(late(&KEEPS_LOG_FOR_SLOTS, Some(true), Some("orders")), Some(High));
    assert_eq!(late(&KEEPS_LOG_FOR_SLOTS, Some(true), None), Some(Low));
    assert_eq!(late(&KEEPS_LOG_FOR_SLOTS, None, None), Some(Low));
    // An engine without slots has no such consumers.
    assert_eq!(late(&PROFILE, None, None), Some(High));
}

#[test]
fn a_late_copy_says_by_how_much_and_why() {
    let late = |role, seconds: Option<f64>| {
        only(replica(role, |copy| {
            (copy.lag_seconds, copy.lag_bytes) = (seconds, Some(2.0 * FAR_BEHIND));
        }))
    };
    let time = late(ReplicaRole::Replica, Some(120.0));
    assert!(time.title.starts_with("The replica copy is 2 min behind"), "{}", time.title);
    assert!(late(ReplicaRole::Replica, None).title.contains("2.0 FAR_BEHIND of log behind"));
    assert!(late(ReplicaRole::ThisServer, None).title.starts_with("This server is"));
    let delayed = |profile| {
        let mut copy = Replica::new("copy", ReplicaRole::Replica);
        (copy.lag_seconds, copy.delay_seconds) = (Some(120.0), Some(3_600.0));
        only(reported(profile, copy)).summary
    };
    assert!(delayed(&PROFILE).contains("(SOURCE_DELAY)"));
    assert!(delayed(&KEEPS_LOG_FOR_SLOTS).contains("(recovery_min_apply_delay)"));
}

#[test]
fn a_consumer_of_another_database_is_that_databases_lag() {
    let consumer = |logical: Option<bool>, database: Option<&str>| {
        replica(ReplicaRole::Replica, |copy| {
            copy.lag_seconds = Some(60.0);
            copy.logical = logical;
            copy.database = database.map(Into::into);
        })
    };
    assert!(consumer(Some(true), Some("billing")).is_empty());
    assert!(only(consumer(Some(true), Some("ORDERS"))).title.starts_with("The logical consumer copy"));
    assert_eq!(consumer(Some(true), None).len(), 1);
    // A copy of the whole server has every database.
    assert!(only(consumer(None, Some("billing"))).title.starts_with("The replica copy"));
}

#[test]
fn a_stopped_copy_says_what_the_engine_said() {
    use ReplicaCondition::{NotReceiving, Stopped, ThreadsStopped};
    let stopped = |role, condition, error: Option<&str>| {
        only(replica(role, |copy| {
            copy.condition = condition;
            copy.error = error.map(Into::into);
        }))
    };
    let copy = stopped(ReplicaRole::Replica, Stopped, None);
    assert_eq!((copy.severity, copy.fix.as_ref().unwrap().summary.as_str()), (Severity::High, "Its own fix."));
    assert!(copy.title.starts_with("The replica copy isn't receiving"), "{}", copy.title);
    assert!(!copy.summary.contains("The last error was"));
    let failed = stopped(ReplicaRole::Replica, Stopped, Some("disk full"));
    assert!(failed.summary.contains("The last error was"), "{}", failed.summary);

    let no_receiver = |role, condition| {
        stopped(role, condition, None).summary.starts_with("This standby is set up to stream from its primary")
    };
    assert!(no_receiver(ReplicaRole::ThisServer, NotReceiving));
    assert!(!no_receiver(ReplicaRole::Replica, NotReceiving));
    assert!(!no_receiver(ReplicaRole::ThisServer, Stopped));
    let threads = stopped(ReplicaRole::ThisServer, ThreadsStopped, None);
    assert_eq!((threads.severity, threads.actionability), (Severity::Low, Actionability::Information));
    let group = |name: &str| {
        let mut copy = Replica::new(name, ReplicaRole::ThisServer);
        copy.condition = Stopped;
        reported(&PROFILE, copy).len()
    };
    assert_eq!((group("Group_Replication_applier"), group("group")), (0, 1));
}

fn slot(bytes: f64, change: impl FnOnce(&mut Replica)) -> Vec<Finding> {
    replica(ReplicaRole::Slot, |slot| {
        slot.condition = ReplicaCondition::SlotInactive;
        slot.lag_bytes = Some(bytes);
        change(slot);
    })
}

#[test]
fn an_unused_slot_matters_from_a_gigabyte() {
    assert!(slot(FAR_BEHIND - 1.0, |_| ()).is_empty());
    assert_eq!(severity(&slot(FAR_BEHIND, |_| ())), Some(Severity::Low));
    assert!(slot(FAR_BEHIND, |slot| slot.condition = ReplicaCondition::SlotActive).is_empty());
    assert!(slot(FAR_BEHIND, |slot| slot.lag_bytes = None).is_empty());
    let status = |status: &str| only(slot(FAR_BEHIND, |slot| slot.wal_status = Some(status.into())));
    assert_eq!(status("reserved").severity, Severity::Low);
    assert_eq!(status("unreserved").severity, Severity::Medium);
    let lost = status("lost");
    assert_eq!(lost.severity, Severity::Medium);
    assert!(lost.title.contains("no longer usable"), "{}", lost.title);
    assert!(lost.fix.unwrap().sql.is_some(), "how to inspect it");
}

#[test]
fn a_slot_says_what_limits_the_log_it_keeps() {
    let said = |change: fn(&mut Replica)| only(slot(FAR_BEHIND, change)).summary;
    let known = |slot: &mut Replica| slot.wal_status = Some("reserved".into());
    assert!(said(|slot| slot.safe_wal_bytes = Some(5.0 * FAR_BEHIND)).contains("WAL safety margin is 5.0 FAR_BEHIND"));
    assert!(said(known).contains("no configured WAL retention limit"));
    assert!(!said(|_| ()).contains("no configured WAL retention limit"), "the status wasn't read");
    assert!(said(|slot| slot.sync = Some("logical".into())).contains("logical slot"));
    assert!(said(|slot| slot.inactive_seconds = Some(7_200.0)).contains("has been inactive for 2 h"));
}

/// An owner that can't name a statement to inspect a slot reports none.
#[test]
fn a_slot_needs_its_owners_statement() {
    let lost = |inspect_slot| {
        let mut slot = Replica::new("copy", ReplicaRole::Slot);
        slot.wal_status = Some("lost".into());
        let scan = ScanFixture::healthy().pressure(|pressure| pressure.replicas.push(slot)).admit();
        let advice = NativeAdvice { inspect_slot, ..NativeAdvice::default() };
        ReplicaLagDiagnosis::bind(scan.engine(), advice).run(&scan.scan()).unwrap().listed.len()
    };
    assert_eq!(lost(Some(inspect)), 1);
    assert_eq!(lost(None), 0);
}

#[test]
fn a_copy_counts_only_when_the_capture_before_was_in_trouble_too() {
    let copy = |name: &str, database: &str, lag: f64| {
        let mut copy = Replica::new(name, ReplicaRole::Replica);
        (copy.database, copy.lag_seconds) = (Some(database.into()), Some(lag));
        copy
    };
    let server = ScanFixture::of(&PROFILE).admit().scan().server().clone();
    let judged = |before: &[Replica], now: Replica| {
        let lasting = Lasting::between(before, vec![((), now)], &server, NativeAdvice::default());
        (lasting.copies.len(), lasting.unconfirmed)
    };
    let (kept, held_back) = ((1, false), (0, true));

    assert_eq!(judged(&[], copy("east", "shop", 60.0)), held_back);
    assert_eq!(judged(&[copy("east", "shop", 60.0)], copy("east", "shop", 60.0)), kept);
    // In time before, another copy, the same name in another database: none of them says that this one was late.
    for before in [copy("east", "shop", 1.0), copy("west", "shop", 60.0), copy("east", "crm", 60.0)] {
        assert_eq!(judged(&[before], copy("east", "shop", 60.0)), held_back);
    }
    // A copy that is in time is shown at once.
    assert_eq!(judged(&[], copy("east", "shop", 1.0)), kept);
}
