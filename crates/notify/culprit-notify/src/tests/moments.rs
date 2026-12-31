use super::{
    AlertBatchInput, AlertCategory, AlertEvaluationPolicy, AlertEvaluator, AlertSeverity, AlertTransition,
    DeduplicationState, DeduplicationStore, DurableFileDeduplicationStore, IncidentAlertInput, NotificationRoute,
    Notifier, PendingRouteDelivery, SanitizedAlertEvent, sample_incident,
};
use crate::evaluator::QUIET_HOURS;
use chrono::{DateTime, Duration, Utc};
use culprit_model::{
    UtcInstant,
    moment::{Happened, MomentTime, MomentTrouble},
};

const REVIEW: &str = "Open the saved observation in Culprit to review the evidence and next steps.";
const OVER: &str = "It was over at once, so no all-clear will follow.";

/// So many minutes after two o'clock in the night of a Sunday.
fn at(minutes: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_795_917_600, 0).unwrap() + Duration::minutes(minutes)
}
fn stamp(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
fn utc(time: DateTime<Utc>) -> MomentTime {
    MomentTime::Utc(UtcInstant::parse(&stamp(time)).unwrap())
}

/// An incident of this trouble, which had happened so many times by then.
fn incident(id: &str, trouble: &str, times: u32, last: DateTime<Utc>) -> IncidentAlertInput {
    let trouble = MomentTrouble { key: trouble.into(), is_deadlock: false };
    IncidentAlertInput {
        episode_id: id.into(),
        happened: Some(Happened { trouble, times, last: Some(utc(last)) }),
        ..sample_incident("1", "happened", &stamp(last), &stamp(last))
    }
}
/// Each deadlock has an incident of its own.
fn deadlock(trouble: &str, minute: i64) -> IncidentAlertInput {
    let mut deadlock = incident(&format!("{trouble} at {minute}"), trouble, 1, at(minute));
    deadlock.happened.as_mut().unwrap().trouble.is_deadlock = true;
    deadlock
}

fn says(state: &mut DeduplicationState, minute: i64, incidents: Vec<IncidentAlertInput>) -> Vec<SanitizedAlertEvent> {
    let batch = AlertBatchInput { evaluated_at: stamp(at(minute)), incidents, ..Default::default() };
    AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap().evaluate(&batch, state).unwrap()
}
fn sentences(events: &[SanitizedAlertEvent]) -> Vec<&str> {
    events.iter().map(|event| event.summary.as_str()).collect()
}

#[test]
fn a_deadlock_that_comes_every_minute_has_one_message_in_two_days_and_the_next_says_how_often_it_came() {
    let mut state = DeduplicationState::default();
    let quiet = QUIET_HOURS * 60;
    let mut told = vec![];
    for minute in 0..=quiet {
        // Each batch shows the last ones once more.
        let shown = (minute - 2..=minute).filter(|minute| *minute >= 0).map(|minute| deadlock("carts", minute));
        told.extend(says(&mut state, minute, shown.collect()).into_iter().map(|event| (minute, event)));
    }
    let [(0, first), (last, next)] = &told[..] else { panic!("{told:#?}") };
    assert_eq!(*last, quiet);
    assert_eq!(first.summary, format!("This happened at {}. {OVER} {REVIEW}", stamp(at(0))));
    let often = "Since the last message about it, it has happened at least 2,880 times.";
    assert_eq!(next.summary, format!("This happened at {}. {often} {OVER} {REVIEW}", stamp(at(quiet))));
    assert_eq!((first.transition, &first.dedup_key), (AlertTransition::Happened, &next.dedup_key));
    assert!(!first.transition.is_resolution() && !first.opens_tracked_lifecycle());
    assert_eq!(first.badge(), "critical");
}

#[test]
fn a_job_that_fails_every_night_is_told_again_and_again_and_not_only_once() {
    let mut state = DeduplicationState::default();
    let night = |night: i64| night * 24 * 60;
    let mut told = vec![];
    for nth in 0..=6 {
        // It is one incident all the time, because it always fails again within two days.
        let failed = incident("the job", "nightly backup", u32::try_from(nth + 1).unwrap(), at(night(nth)));
        let events = says(&mut state, night(nth) + 5, vec![failed.clone()]);
        told.extend(events.iter().map(|event| (nth, event.summary.contains("at least 2 times"))));
        assert!(says(&mut state, night(nth) + 10, vec![failed]).is_empty(), "the same night again");
    }
    assert_eq!(told, [(0, false), (2, true), (4, true), (6, true)]);
}

#[test]
fn a_collector_that_starts_tells_yesterday_once_for_each_cause_with_its_time() {
    let mut state = DeduplicationState::default();
    let day = 24 * 60;
    let yesterday = [("carts", 600), ("carts", 640), ("visits", 700), ("carts", 660), ("orders", 200)];
    let found = yesterday.map(|(trouble, minute)| deadlock(trouble, minute)).to_vec();
    let told = says(&mut state, day + 300, found);
    let expected = [
        format!("This happened at {}. It has happened at least 3 times so far. {OVER} {REVIEW}", stamp(at(660))),
        format!("This happened at {}. {OVER} {REVIEW}", stamp(at(700))),
    ];
    assert_eq!(sentences(&told), expected);
    assert_eq!(told[0].observed_at, stamp(at(660)), "and not as if it were now");

    // The one that was too old is told as soon as it happens again.
    let told = says(&mut state, day + 400, vec![deadlock("orders", day + 390)]);
    let again =
        format!("This happened at {}. It has happened at least 2 times so far. {OVER} {REVIEW}", stamp(at(day + 390)));
    assert_eq!(sentences(&told), [again]);
}

#[test]
fn a_restart_of_the_notifier_brings_no_second_message_and_loses_no_count() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let mut state = DeduplicationState::default();
    let told = says(&mut state, 1, vec![deadlock("carts", 0)]);
    state.pending_deliveries = vec![PendingRouteDelivery {
        route: "operations".into(),
        queued_at: stamp(at(1)),
        event: told[0].clone(),
        opening_ended: false,
    }];
    store.save(&state).unwrap();
    let loaded = culprit_model::i18n::scope("de", || store.load().unwrap());
    assert!(!loaded.requires_replacement);
    let mut state = loaded.state;
    assert_eq!(state.pending_deliveries[0].event, told[0], "it waits in the words in which it was written");
    assert!(says(&mut state, 2, vec![deadlock("carts", 0), deadlock("carts", 1)]).is_empty());
    let later = QUIET_HOURS * 60 + 1;
    let told = says(&mut state, later, vec![deadlock("carts", later)]);
    assert!(told[0].summary.contains("at least 2 times"), "{told:?}");
}

#[test]
fn a_message_says_whose_clock_it_was_or_that_nobody_knows_the_time() {
    let of = |last: Option<MomentTime>| {
        let mut one = deadlock("carts", 0);
        one.happened.as_mut().unwrap().last = last;
        let told = says(&mut DeduplicationState::default(), 5, vec![one]);
        told[0].summary.strip_suffix(&format!(" {OVER} {REVIEW}")).unwrap().to_owned()
    };
    let between = MomentTime::Between {
        after: UtcInstant::parse("2026-11-29T01:00:00Z").unwrap(),
        until: UtcInstant::parse("2026-11-29T01:05:00Z").unwrap(),
    };
    let undated = format!("The server doesn't say when this happened. Culprit read about it at {}.", stamp(at(0)));
    assert_eq!(
        [
            of(Some(MomentTime::OfServer("2026-11-29T03:12:00".into()))),
            of(Some(between)),
            of(None),
            // A batch comes from outside, so its words stay hidden.
            of(Some(MomentTime::OfServer("call the operator".into()))),
        ],
        [
            "This happened at 2026-11-29T03:12:00 on the server's clock.",
            "This happened between 2026-11-29T01:00:00Z and 2026-11-29T01:05:00Z, once or several times.",
            &undated,
            &undated,
        ]
    );
}

/// A collector before this version wrote no more than that it was over at once. The first times that anybody counted are
/// those of the next row.
#[test]
fn an_incident_whose_row_does_not_name_its_trouble_raises_no_alert_and_counts_for_nothing() {
    let mut state = DeduplicationState::default();
    let unnamed = IncidentAlertInput { happened: None, ..incident("before", "", 1, at(0)) };
    assert!(says(&mut state, 5, vec![unnamed.clone()]).is_empty());
    assert_eq!(state, DeduplicationState::default());
    let told = says(&mut state, 6, vec![unnamed, incident("after", "backup", 1, at(3))]);
    assert_eq!(sentences(&told), [format!("This happened at {}. {OVER} {REVIEW}", stamp(at(3)))]);
}

/// A batch can show a whole week. The journal only knows the last days of it.
#[test]
fn an_old_incident_counts_for_nothing_however_often_a_batch_shows_it() {
    let mut state = DeduplicationState::default();
    let day = 24 * 60;
    let old = deadlock("carts", 0);
    assert_eq!(says(&mut state, 1, vec![old.clone()]).len(), 1);
    for later in [3 * day + 2, 3 * day + 7, 3 * day + 12] {
        assert!(says(&mut state, later, vec![old.clone()]).is_empty());
        assert!(state.moments.is_empty());
    }
    let told = says(&mut state, 4 * day, vec![old, deadlock("carts", 4 * day)]);
    assert!(told[0].summary.contains("at least once"), "{told:?}");
}

#[test]
fn a_damaged_journal_of_moments_is_replaced_as_a_whole() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let mut state = DeduplicationState::default();
    says(&mut state, 1, vec![deadlock("carts", 0)]);
    store.save(&state).unwrap();
    let path = dir.path().join("notify-dedup.json");
    let clean: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let trouble = format!("/state/troubles/{}", state.troubles.keys().next().unwrap());
    for pointer in ["/state/moments/0/1/until", &format!("{trouble}/until"), &format!("{trouble}/told_at")] {
        let mut bad = clean.clone();
        *bad.pointer_mut(pointer).unwrap() = "yesterday".into();
        std::fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(store.load().unwrap().requires_replacement, "{pointer}");
    }
}

/// A deadlock is an incident, so whoever wants all incidents has it too. Whoever names only deadlocks gets nothing else.
#[test]
fn a_route_can_have_only_deadlocks_and_one_for_incidents_has_them_too() {
    use AlertCategory::{Deadlock, HighFinding, Incident};
    let route = |name: &str, categories: &[AlertCategory]| NotificationRoute {
        name: name.into(),
        sink: "custom-test".into(),
        categories: categories.iter().copied().collect(),
        min_severity: AlertSeverity::High,
        send_resolutions: true,
        settings: serde_json::Value::Null,
    };
    let routes = [
        route("developers", &[Deadlock]),
        route("everything", &[Incident]),
        route("both", &[Deadlock, Incident]),
        route("findings", &[HighFinding]),
    ];
    let lasts = sample_incident("1", "active", &stamp(at(0)), &stamp(at(1)));
    let batch = AlertBatchInput {
        evaluated_at: stamp(at(1)),
        incidents: vec![deadlock("carts", 0), incident("backup", "failed job", 1, at(0)), lasts],
        ..Default::default()
    };
    let (events, state) = AlertEvaluator::new(AlertEvaluationPolicy::default())
        .unwrap()
        .evaluate_for_routes(batch.validate_history_keys().unwrap(), Default::default(), &Notifier::new(), &routes)
        .unwrap();
    assert_eq!(events.len(), 3, "{events:#?}");
    let of = |name: &str| -> Vec<_> {
        let sent = state.pending_deliveries.iter().filter(|sent| sent.route == name);
        let mut sent: Vec<_> = sent.map(|sent| (sent.event.category.slug(), sent.event.transition)).collect();
        sent.sort_by_key(|(category, transition)| (*category, *transition != AlertTransition::Happened));
        sent
    };
    let deadlock = ("deadlock", AlertTransition::Happened);
    let all = vec![deadlock, ("incident", AlertTransition::Happened), ("incident", AlertTransition::Triggered)];
    assert_eq!(of("developers"), [deadlock]);
    assert_eq!([of("everything"), of("both")], [all.clone(), all], "each of them once");
    assert!(of("findings").is_empty());
}

/// The journal of another version is discarded. Whatever is still open then comes once more, with the same key as before,
/// so that a sink that goes by the key keeps one alert or issue for it.
#[test]
fn after_an_upgrade_an_open_incident_is_told_once_more_with_its_old_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let open = sample_incident("1", "active", &stamp(at(0)), &stamp(at(1)));
    let mut state = DeduplicationState::default();
    let first = says(&mut state, 1, vec![open.clone()]);
    store.save(&state).unwrap();
    let path = dir.path().join("notify-dedup.json");
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(says(&mut store.load().unwrap().state, 6, vec![open.clone()]).is_empty());

    std::fs::write(&path, saved.replace("culprit.notify.v7", "culprit.notify.v6")).unwrap();
    let loaded = store.load().unwrap();
    assert!(loaded.requires_replacement);
    let mut state = loaded.state;
    let again = says(&mut state, 6, vec![open.clone()]);
    assert_eq!([&first[0].dedup_key], [&again[0].dedup_key]);
    assert!(says(&mut state, 11, vec![open]).is_empty());
}
