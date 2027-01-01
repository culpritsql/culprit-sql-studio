use super::*;
#[cfg(test)]
use culprit_model::error::PressureReading;
use culprit_protocol::FleetHealthSchedule;
#[cfg(test)]
use culprit_protocol::lost_read::{EndUnknown, ReadEnd};
#[cfg(test)]
use culprit_protocol::{
    OutboxLimits, PoolRest, RestReason, WorkTimes,
    collector_fleet::{MAX_FLEET_TARGETS, MAX_TARGET_SCHEDULES},
};

/// The connection and the group of each schedule. The one of the connection `watch` finds incidents.
pub(super) struct Inventory(pub(super) &'static [(&'static str, &'static str)]);
impl FleetHealthInventory for Inventory {
    fn visit_health_schedules(
        &self,
        shard: &str,
        _: bool,
        visit: &mut dyn FnMut(FleetHealthSchedule<'_>) -> Result<()>,
    ) -> Result<()> {
        assert_eq!(shard, "alpha");
        self.0.iter().try_for_each(|(connection, group)| {
            visit(FleetHealthSchedule {
                target: connection,
                connection,
                admission_group: group,
                schedule: "private-schedule-canary",
                finds_incidents: *connection == "watch",
                longest_silence: Duration::from_secs(180),
            })
        })
    }
}

const ONE: Inventory = Inventory(&[("private-connection-canary", "private-group-canary")]);

pub fn health() -> CollectorHealth {
    CollectorHealth::new(&ONE, "alpha").unwrap()
}

#[cfg(test)]
pub(super) fn outage(sign_in: Option<&str>) -> ArchiveOutage {
    ArchiveOutage { lasted: Duration::from_secs(90), awaited: None, sign_in: sign_in.map(str::to_owned) }
}
#[cfg(test)]
pub(super) fn status(debts: u32) -> culprit_protocol::OutboxStatus<()> {
    culprit_protocol::OutboxStatus {
        outbox_id: "fixture".into(),
        limits: OutboxLimits::default(),
        captures: 0,
        quarantine_rules: QuarantineCounts::default(),
        ready: 0,
        unarchived: 0,
        oldest_unarchived_ms: None,
        source_debts: debts,
        unconfirmed_sources: debts,
        unfinished: 0,
        connection_controls_pending: 0,
        charged_bytes: 0,
        dropped_context: Default::default(),
        failed_work: Vec::new(),
        unread: Vec::new(),
        resting_pools: Vec::new(),
        entries: vec![],
        next_cursor: None,
    }
}

#[test]
fn each_connection_whose_saved_captures_had_to_go_for_room_has_a_line_until_none_is_missing() {
    let health = health();
    let lines = |dropped: &[(&str, u32)]| {
        let mut status = status(0);
        status.dropped_context = dropped.iter().map(|(connection, kinds)| ((*connection).to_owned(), *kinds)).collect();
        health.outbox(&status).unwrap();
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        metrics.lines().filter(|line| line.contains("dropped_context")).map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(
        lines(&[("orders", 1), ("shop", 3)]),
        [
            "culprit_collector_outbox_dropped_context{connection=\"orders\"} 1",
            "culprit_collector_outbox_dropped_context{connection=\"shop\"} 3"
        ]
    );
    assert!(lines(&[]).is_empty());
}

#[test]
fn a_diagnosis_that_cannot_be_saved_names_what_moved_and_how_long_it_has_been_pending() {
    let health = health();
    let lines = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let lines = metrics.lines().filter(|line| line.starts_with("culprit_collector_diagnosis_"));
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    let error = culprit_model::locate_error!(DeliveryProblem::Conflict.error(), "diagnostic.commit.head");
    let moved = error.diagnostic().unwrap().code_rule();
    let hour_ago = crate::clock::now().timestamp_millis() - 3_600_000;
    health.stale_input(Some(StaleInput { moved: moved.clone(), collected_until_ms: Some(hour_ago) })).unwrap();
    let [stale, ahead, age] = &lines()[..] else { panic!("{:?}", lines()) };
    assert_eq!(stale, "culprit_collector_diagnosis_stale{moved=\"diagnostic.commit.head\"} 1");
    assert_eq!(ahead, "culprit_collector_diagnosis_oldest_pending_clock_ahead 0");
    let age = age.strip_prefix("culprit_collector_diagnosis_oldest_pending_age_seconds ").unwrap();
    assert!((3_600..3_660).contains(&age.parse::<i64>().unwrap()), "{age}");
    health.stale_input(Some(StaleInput { moved, collected_until_ms: None })).unwrap();
    assert_eq!(lines().len(), 1, "an unknown age has no line");
    health.stale_input(None).unwrap();
    assert!(lines().is_empty());
}

/// The collector repeats all of its counts with every poll, and only one that has grown is news.
#[tokio::test(start_paused = true)]
async fn a_server_that_was_forgotten_once_is_named_for_an_hour_and_not_for_ever() {
    let health = health();
    let is_named = |samples| {
        health.refused_diagnosis("orders", &culprit_protocol::DiagnosisRefusal::ServerForgotten, samples).unwrap();
        health.readiness().unwrap().1.iter().any(|line| line.starts_with("server-forgotten: "))
    };
    assert!(is_named(1));
    tokio::time::advance(Duration::from_secs(50 * 60)).await;
    assert!(is_named(1));
    tokio::time::advance(Duration::from_secs(50 * 60)).await;
    assert!(!is_named(1));
    assert!(is_named(2), "it has happened again");
}

#[test]
fn a_refused_diagnosis_names_its_database_and_the_reason() {
    use culprit_protocol::DiagnosisRefusal;
    let health = health();
    health.refused_diagnosis("orders", &DiagnosisRefusal::ClockWentBack, 1).unwrap();
    let content = DiagnosisRefusal::Content { rule: Some("diagnostic.history.groups".into()) };
    health.refused_diagnosis("a \"quoted\"\none", &content, 1).unwrap();
    health.refused_diagnosis("a \"quoted\"\none", &content, 3).unwrap();
    for (rule, samples) in [(Some("first.rs:7"), 2), (Some("second.rs:9"), 3), (None, 1)] {
        let question = DiagnosisRefusal::Question { question: "a-question".into(), rule: rule.map(str::to_owned) };
        health.refused_diagnosis("orders", &question, samples).unwrap();
    }
    for samples in 1..=1_000 {
        let rule = Some("third.rs:4".into());
        let incident = DiagnosisRefusal::Incident { incident: format!("incident-{samples}"), rule };
        health.refused_diagnosis("orders", &incident, samples).unwrap();
    }
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    let lines = metrics.lines().filter(|line| line.contains("diagnosis_refused")).collect::<Vec<_>>();
    assert_eq!(
        lines,
        [
            r#"culprit_collector_diagnosis_refused_total{connection="a \"quoted\"\none",reason="diagnostic.history.groups"} 3"#,
            r#"culprit_collector_diagnosis_refused_total{connection="orders",reason="a-question"} 6"#,
            r#"culprit_collector_diagnosis_refused_total{connection="orders",reason="clock-went-back"} 1"#,
            r#"culprit_collector_diagnosis_refused_total{connection="orders",reason="incident-not-planned"} 1000"#,
        ]
    );
}

#[test]
fn unusable_evidence_is_counted_by_database_and_reason_and_no_label_names_the_sample() {
    use crate::delivery::recovery::EvidenceProblem::{MissingCapture, OversizedItem};
    let health = health();
    for problem in [OversizedItem, MissingCapture, OversizedItem] {
        health.unusable_evidence("orders", problem).unwrap();
    }
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    let lines = metrics.lines().filter(|line| line.contains("evidence_unusable")).collect::<Vec<_>>();
    assert_eq!(
        lines,
        [
            r#"culprit_collector_evidence_unusable_total{connection="orders",reason="missing-capture"} 1"#,
            r#"culprit_collector_evidence_unusable_total{connection="orders",reason="oversized-item"} 2"#,
        ]
    );
}

#[test]
fn an_empty_queue_and_a_queue_that_could_not_be_read_look_different() {
    let health = health();
    let waiting = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let value = |name: &str| {
            let name = format!("culprit_collector_outbox_{name} ");
            metrics.lines().find_map(|line| line.strip_prefix(&name)).map(|value| value.parse::<i64>().unwrap())
        };
        (value("pending_captures"), value("oldest_pending_age_seconds"), value("oldest_pending_clock_ahead"))
    };
    assert_eq!(waiting(), (None, None, None), "nothing was read yet");
    health.outbox(&status(0)).unwrap();
    assert_eq!(waiting(), (Some(0), None, None), "an empty queue has a count and no age");
    let mut sample = status(0);
    sample.unarchived = 3;
    sample.oldest_unarchived_ms = Some(crate::clock::now().timestamp_millis() - 90_000);
    health.outbox(&sample).unwrap();
    let (count, age, ahead) = waiting();
    assert_eq!((count, ahead), (Some(3), Some(0)));
    assert!((90..150).contains(&age.unwrap()), "{age:?}");
    sample.oldest_unarchived_ms = Some(crate::clock::now().timestamp_millis() + 90_000);
    health.outbox(&sample).unwrap();
    assert_eq!(waiting(), (Some(3), Some(0), Some(1)));
    health.with(|state| state.outbox.as_mut().unwrap().updated_at -= MAX_STATUS_AGE + Duration::from_secs(1)).unwrap();
    assert_eq!(waiting(), (None, None, None), "an old sample says nothing about the queue now");
}

#[test]
fn outbox_metrics_include_reserved_connection_slots_even_when_byte_usage_is_low() {
    let health = health();
    let mut sample = status(0);
    sample.limits.max_captures = 80;
    sample.captures = 60;
    sample.connection_controls_pending = 19;
    sample.charged_bytes = 12_288;
    health.outbox(&sample).unwrap();
    let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    for metric in ["limit_captures 80", "captures 60", "connection_controls_pending 19", "charged_bytes 12288"] {
        let expected = format!("culprit_collector_outbox_{metric}");
        assert!(body.lines().any(|line| line == expected), "{expected}");
    }
}
#[cfg(test)]
pub(super) fn event(status: CollectionStatus) -> FleetCollectionEvent {
    FleetCollectionEvent {
        target: "private-connection-canary".into(),
        connection: "private-connection-canary".into(),
        schedule: "private-schedule-canary".into(),
        work: FleetWork::Capture,
        status,
        native_coverage: None,
        unavailable_sources: vec![],
        cut_lists: vec![],
        untracked_sessions: None,
        hidden_start: None,
        resting_definitions: None,
        capture: None,
        error_code: None,
        diagnostic: None,
        next_allowed_seconds: None,
        gap: None,
        refused_followup: None,
        followup_delay_ms: None,
        past_load: false,
        times: Default::default(),
    }
}

#[test]
fn storage_codes_separate_series_by_namespace_and_number() {
    use culprit_model::error::{FailureClass, IoFailure, StorageCode};

    let health = health();
    let mut event = event(CollectionStatus::Incomplete(CollectionStop::StorageFailed));
    for code in [
        StorageCode::Os(8),
        StorageCode::classify_native("sqlite", 8).unwrap().1,
        StorageCode::Os(8),
        StorageCode::Os(30),
    ] {
        let error = locate_error!(CollectionStop::StorageFailed.error(), "health.test.storage")
            .with_class(FailureClass::Io { kind: IoFailure::Permission, code: Some(code) });
        let wire = serde_json::to_value(error.diagnostic()).unwrap();
        event.diagnostic = serde_json::from_value(wire).unwrap();
        health.collection(&event).unwrap();
    }

    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    for (code, count) in [("os.8", 2), ("sqlite.8", 1), ("os.30", 1)] {
        let line = format!(
            "culprit_collector_failure_diagnostics_total{{operation=\"collection\",locator=\"health.test.storage\",class=\"io.permission\",system_code=\"{code}\"}} {count}"
        );
        assert!(metrics.lines().any(|sample| sample == line));
    }
}

#[test]
fn the_largest_supported_schedule_population_can_report_all_native_observations() {
    let health = health();
    let schedules = MAX_FLEET_TARGETS * MAX_TARGET_SCHEDULES;
    health
        .with(|state| {
            let mut template = state.schedules.values().next().unwrap().clone();
            let observed = Instant::now();
            template.last_attempt = Some(observed);
            template.last_complete = Some(observed);
            template.last_native_observation = Some(observed);
            template.native_coverage = Some(SourceState::NotApplicable);
            template.untracked_sessions = Some(MissingIdentity::Member);
            // Longer than the longest list of rights that a read declares.
            template.refused = Some(SourceRefusal::switched_off(&"x".repeat(512)));
            template.stopped = Some(CollectionStop::CancellationUnconfirmed);
            template.attempts = u64::MAX;
            template.complete = u64::MAX;
            template.incomplete = u64::MAX;
            let since = observed + Duration::from_secs(1);
            state.busy.insert(template.group.clone(), Busy { stopped: CollectionStop::PressureUnavailable, since });
            state.schedules.clear();
            for ordinal in 0..schedules {
                let mut schedule = template.clone();
                let key = (format!("{ordinal:064}"), "standard-query-history".to_owned());
                schedule.labels = labels(&key.0, &key);
                state.schedules.insert(key, schedule);
            }
        })
        .unwrap();
    let reply = health.reply().unwrap();
    assert!(reply.metrics.len() < MAX_METRICS_BYTES);
    let metrics = String::from_utf8(reply.metrics).unwrap();
    assert_eq!(metrics.matches("culprit_collector_schedule_native_coverage{").count(), schedules);
    assert_eq!(metrics.matches("culprit_collector_schedule_").count(), 14 * schedules);
}

#[tokio::test(start_paused = true)]
async fn a_schedule_shows_whether_it_never_observed_found_nothing_saw_a_part_failed_or_met_a_full_pool() {
    let health = health();
    let shown = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let value = |name: &str| {
            let line =
                metrics.lines().find(|line| line.starts_with(&format!("culprit_collector_schedule_{name}{{")))?;
            Some(line.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap())
        };
        let label = |name: &str| {
            let line =
                metrics.lines().find(|line| line.starts_with(&format!("culprit_collector_schedule_{name}{{")))?;
            Some(line.rsplit('"').nth(1).unwrap().to_owned())
        };
        let age = value("last_native_observation_age_seconds");
        (value("failed").unwrap(), label("stopped"), label("native_coverage"), age)
    };
    let read = async |stopped: Option<CollectionStop>, native_coverage| {
        let status = stopped.map_or(CollectionStatus::Complete, CollectionStatus::Incomplete);
        health.collection(&FleetCollectionEvent { native_coverage, ..event(status) }).unwrap();
        tokio::time::advance(Duration::from_secs(60)).await;
        shown()
    };
    let named = |word: &str| Some(word.to_owned());
    let (broken, partly) = (Some(CollectionStop::InvalidPage), Some(SourceState::Partial));
    assert_eq!(shown(), (0, None, None, None), "nothing was read yet");
    // A failed read is no observation, however much it had read.
    assert_eq!(read(broken, partly).await, (1, named("invalid-page"), named("partial"), None));
    assert_eq!(read(None, Some(SourceState::Unavailable)).await, (0, None, named("unavailable"), None));
    assert_eq!(read(None, Some(SourceState::Empty)).await, (0, None, named("empty"), Some(60)));
    assert_eq!(read(None, partly).await, (0, None, named("partial"), Some(60)));
    assert_eq!(read(broken, partly).await, (1, named("invalid-page"), named("partial"), Some(120)));
    assert_eq!(read(Some(CollectionStop::Pressure), None).await, (1, named("pressure"), None, Some(180)));
    let unmeasured = Some(CollectionStop::PressureUnavailable);
    assert_eq!(read(unmeasured, None).await, (1, named("pressure-unavailable"), None, Some(240)));
    // An activity poll doesn't say how much it covers, and a complete one is still an observation.
    assert_eq!(read(None, None).await, (0, None, None, Some(60)));
}

#[tokio::test(start_paused = true)]
async fn a_missed_poll_a_source_that_refuses_a_busy_pool_and_a_hold_look_different() {
    const FOUR: Inventory =
        Inventory(&[("missed", "north"), ("refused", "north"), ("busy", "west"), ("waits", "west")]);
    let health = CollectorHealth::new(&FOUR, "alpha").unwrap();
    let report = |database: &str, status| {
        let (target, connection) = (database.into(), database.into());
        health.collection(&FleetCollectionEvent { target, connection, ..event(status) }).unwrap();
    };
    // Whether each database is overdue, and the reasons that it names.
    let shown = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        ["missed", "refused", "busy", "waits"].map(|database| {
            let of = |name: &str| {
                let start = format!("culprit_collector_schedule_{name}{{connection=\"{database}\"");
                metrics.lines().filter(|line| line.starts_with(&start)).map(str::to_owned).collect::<Vec<_>>()
            };
            let reasons = of("stopped").into_iter().map(|line| line.rsplit('"').nth(1).unwrap().to_owned());
            (of("overdue")[0].ends_with(" 1"), reasons.collect::<Vec<_>>().join(" "))
        })
    };
    let is = |overdue, reasons: &str| (overdue, reasons.to_owned());
    for database in ["missed", "refused", "busy", "waits"] {
        report(database, CollectionStatus::Complete);
    }
    assert_eq!(shown(), [is(false, ""), is(false, ""), is(false, ""), is(false, "")]);

    tokio::time::advance(Duration::from_secs(600)).await;
    report("refused", CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
    report("busy", CollectionStatus::Incomplete(CollectionStop::Pressure));
    // Only the first one can't say why it is late.
    assert_eq!(shown(), [is(true, ""), is(true, "source-unavailable"), is(true, "pressure"), is(true, "pressure")]);

    // Another failure keeps its own reason, and doesn't show that the pool has room again.
    report("waits", CollectionStatus::Incomplete(CollectionStop::InvalidPage));
    let [.., waits] = shown();
    assert_eq!(waits, is(true, "invalid-page pressure"));
    report("busy", CollectionStatus::Complete);
    let [.., busy, waits] = shown();
    assert_eq!((busy, waits), (is(false, ""), is(true, "invalid-page")));

    // A read of this pool may still run, so none of its databases is read.
    let held = wait("west", 1, None);
    health.group_wait(&held).unwrap();
    tokio::time::advance(Duration::from_secs(600)).await;
    let unconfirmed = "cancellation-unconfirmed";
    let [missed, _, busy, waits] = shown();
    assert_eq!(
        [missed, busy, waits],
        [is(true, ""), is(true, unconfirmed), is(true, &format!("invalid-page {unconfirmed}"))]
    );
    health.group_wait(&GroupWait { next: None, ..held }).unwrap();
    assert_eq!(shown()[2], is(true, ""));

    // One connection leads to another database than before. Its neighbour goes on.
    health.source_notice(&SourceNotice::Changed(super::readiness::tests::changed("busy"))).unwrap();
    let [.., busy, waits] = shown();
    assert_eq!((busy, waits), (is(true, "source-changed"), is(true, "invalid-page")));
}

/// A good activity poll says nothing about the load, and the load of one database says nothing about its neighbours.
#[tokio::test(start_paused = true)]
async fn a_load_that_was_too_high_is_shown_wherever_it_counts_until_a_refused_read_is_complete() {
    const WEST: Inventory = Inventory(&[("refused", "west"), ("answers", "west"), ("waits", "west")]);
    for (scope, reason) in [(MeasurementScope::Server, Some("pressure")), (MeasurementScope::Database, None)] {
        let health = CollectorHealth::new(&WEST, "alpha").unwrap();
        let (metric, value) = (Some("avg_cpu_percent".to_owned()), Some(90.0));
        let (resource, limit, sample_age_seconds) = (Some(culprit_model::LimitedResource::Cpu), Some(70.0), Some(12));
        let load = PressureReading { scope, resource, metric, value, limit, sample_age_seconds };
        let diagnostic = load.refusal().diagnostic().cloned();
        let report = |database: &str, status| {
            let (target, connection) = (database.into(), database.into());
            let diagnostic = diagnostic.clone().filter(|_| status != CollectionStatus::Complete);
            let next_allowed_seconds = Some(900);
            let event = FleetCollectionEvent { target, connection, diagnostic, next_allowed_seconds, ..event(status) };
            health.collection(&event).unwrap();
        };
        let shown = || {
            let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
            ["refused", "answers", "waits"].map(|database| {
                let start = format!("culprit_collector_schedule_stopped{{connection=\"{database}\"");
                let line = metrics.lines().find(|line| line.starts_with(&start))?;
                Some(line.rsplit('"').nth(1).unwrap().to_owned())
            })
        };
        let is = |reasons: [Option<&str>; 3]| reasons.map(|reason| reason.map(str::to_owned));
        for database in ["refused", "answers", "waits"] {
            report(database, CollectionStatus::Complete);
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        // Longer than any complete read of before has announced.
        let before = Instant::now() + Duration::from_secs(840);
        report("refused", CollectionStatus::Incomplete(CollectionStop::Pressure));
        assert_eq!(shown(), is([Some("pressure"), reason, reason]), "{scope:?}");
        let mut resting = 0;
        health
            .with(|state| resting = state.schedules.values().filter(|one| one.rests_until > Some(before)).count())
            .unwrap();
        assert_eq!(resting, if reason.is_some() { 3 } else { 1 }, "{scope:?}");
        tokio::time::advance(Duration::from_secs(60)).await;
        report("answers", CollectionStatus::Complete);
        report("refused", CollectionStatus::Incomplete(CollectionStop::PressureUnavailable));
        let unavailable = reason.map(|_| "pressure-unavailable");
        assert_eq!(shown(), is([Some("pressure-unavailable"), None, unavailable]), "{scope:?}");
        // One that went out because it had waited too long doesn't show that this is over, and the next one waits too.
        let (target, connection) = ("refused".into(), "refused".into());
        let past = FleetCollectionEvent { target, connection, past_load: true, ..event(CollectionStatus::Complete) };
        health.collection(&past).unwrap();
        assert_eq!(shown(), is([Some("pressure-unavailable"), None, unavailable]), "{scope:?}");
        // The next one finds room, and nobody has to be refused before that shows.
        report("refused", CollectionStatus::Complete);
        assert_eq!(shown(), is([None, None, None]), "{scope:?}");
    }
}

#[test]
fn missing_attempts_unknown_completion_and_overdue_expected_work_do_not_claim_successful_collection() {
    let health = health();
    assert!(!health.ready().unwrap());
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    assert!(health.ready().unwrap());
    let mut active = status(0);
    active.source_debts = 1;
    health.outbox(&active).unwrap();
    assert!(health.ready().unwrap(), "an owned active read is distinct from an unconfirmed shutdown");
    let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(!body.contains("last_completed_operation_age_seconds"));
    health.with(|s| s.started = Instant::now() - Duration::from_secs(3600)).unwrap();
    assert!(!health.ready().unwrap());
    assert!(
        String::from_utf8(health.reply().unwrap().metrics)
            .unwrap()
            .lines()
            .any(|s| s.starts_with("culprit_collector_schedule_overdue{") && s.ends_with(" 1"))
    );
}
#[test]
fn restored_retry_defers_only_startup_liveness_and_cannot_extend_or_invent_coverage() {
    let health = health();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    let retry = FleetScheduleRetry {
        target: "private-connection-canary",
        connection: "private-connection-canary",
        schedule: "private-schedule-canary",
        remaining: Duration::from_secs(240),
    };
    health.with(|state| state.started = Instant::now() - Duration::from_secs(3600)).unwrap();
    for mismatch in [
        FleetScheduleRetry { target: "other", ..retry },
        FleetScheduleRetry { connection: "other", ..retry },
        FleetScheduleRetry { schedule: "other", ..retry },
        FleetScheduleRetry { remaining: Duration::ZERO, ..retry },
    ] {
        health.restored_retry(mismatch).unwrap();
        assert!(!health.ready().unwrap());
    }

    health.restored_retry(retry).unwrap();
    let reply = health.reply().unwrap();
    assert!(reply.ready);
    let metrics = String::from_utf8(reply.metrics).unwrap();
    assert!(
        metrics.lines().any(|line| line.starts_with("culprit_collector_schedule_overdue{") && line.ends_with(" 1"))
    );
    assert!(!metrics.contains("last_attempt_age_seconds"));
    assert!(!metrics.contains("last_completed_operation_age_seconds"));
    assert!(!metrics.contains("last_native_observation_age_seconds"));
    let held = wait("private-group-canary", 1, None);
    health.group_wait(&held).unwrap();
    assert!(!health.ready().unwrap(), "a saved delay cannot clear a source fence");
    health.group_wait(&GroupWait { next: None, ..held }).unwrap();
    health
        .with(|state| {
            let schedule = state.schedules.values_mut().next().unwrap();
            schedule.restored_due = Some(Instant::now() - schedule.maximum_silence - Duration::from_secs(1));
            schedule.rests_until = None;
        })
        .unwrap();
    health.restored_retry(retry).unwrap();
    assert!(!health.ready().unwrap(), "replaying a delay cannot indefinitely excuse a stalled worker");
    health.collection(&event(CollectionStatus::Incomplete(CollectionStop::Pressure))).unwrap();
    assert!(health.ready().unwrap());
    health.collection(&event(CollectionStatus::Incomplete(CollectionStop::SourceUnavailable))).unwrap();
    assert!(!health.ready().unwrap(), "it has run for an hour, and no read was complete");
}

#[test]
fn an_operation_failure_reports_schedule_metrics_while_only_a_held_source_blocks_pod_readiness() {
    let health = health();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    let mut event = event(CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
    health.collection(&event).unwrap();
    assert!(health.ready().unwrap(), "a remote target failure does not make the collector pod unready");
    let failed_body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(
        failed_body.lines().any(|line| line.starts_with("culprit_collector_schedule_failed{") && line.ends_with(" 1"))
    );
    event.status = CollectionStatus::Complete;
    health.collection(&event).unwrap();
    assert!(health.ready().unwrap());
    let recovered_body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(
        recovered_body
            .lines()
            .any(|line| line.starts_with("culprit_collector_schedule_failed{") && line.ends_with(" 0"))
    );
    let held = wait("private-group-canary", 1, None);
    health.group_wait(&held).unwrap();
    assert!(!health.ready().unwrap());
    health.delivery(&Err(DeliveryProblem::Transport.error())).unwrap();
    health.group_wait(&GroupWait { next: None, ..held }).unwrap();
    assert!(
        health.ready().unwrap(),
        "a destination outage does not claim that the process is dead or SQL collection failed"
    );
    let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(body.contains("culprit_collector_delivery_errors_total{problem=\"transport\"} 1"));
    assert!(body.contains("last_completed_operation_age_seconds"));
}

#[test]
fn expected_source_waits_have_bounded_startup_grace_and_never_count_as_completed_work() {
    let health = health();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    let waiting = event(CollectionStatus::Incomplete(CollectionStop::SourceNotReady));
    health.collection(&waiting).unwrap();
    assert!(health.ready().unwrap());
    health
        .with(|state| {
            let schedule = state.schedules.values().next().unwrap();
            assert_eq!(schedule.complete, 0);
            assert_eq!(schedule.incomplete, 1);
            assert!(schedule.last_complete.is_none());
            assert!(!schedule.last_failed);
            state.started = Instant::now() - Duration::from_secs(3600);
        })
        .unwrap();
    health.collection(&waiting).unwrap();
    assert!(health.ready().unwrap(), "active scheduler attempts keep pod readiness while reporting overdue metric");
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(
        metrics.lines().any(|line| line.starts_with("culprit_collector_schedule_overdue{") && line.ends_with(" 1"))
    );
    health.collection(&event(CollectionStatus::Complete)).unwrap();
    assert!(health.ready().unwrap());
    health
        .with(|state| {
            let schedule = state.schedules.values().next().unwrap();
            assert_eq!(schedule.complete, 1);
            assert_eq!(schedule.incomplete, 2);
        })
        .unwrap();
}

#[test]
fn expected_waits_preserve_prior_errors_and_cannot_hide_stale_completed_work() {
    let health = health();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    health.collection(&event(CollectionStatus::Complete)).unwrap();
    health.collection(&event(CollectionStatus::Incomplete(CollectionStop::SourceUnavailable))).unwrap();
    let waiting = event(CollectionStatus::Incomplete(CollectionStop::SourceNotReady));
    health.collection(&waiting).unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(
        metrics.lines().any(|line| line.starts_with("culprit_collector_schedule_failed{") && line.ends_with(" 1")),
        "a wait is not proof that the previous error recovered"
    );
    health
        .with(|state| {
            let schedule = state.schedules.values().next().unwrap();
            assert!(schedule.last_failed);
            assert_eq!(schedule.complete, 1);
            assert_eq!(schedule.incomplete, 2);
        })
        .unwrap();
    health.collection(&event(CollectionStatus::Complete)).unwrap();
    assert!(health.ready().unwrap());
    health
        .with(|state| {
            let schedule = state.schedules.values_mut().next().unwrap();
            schedule.last_complete = Some(Instant::now() - Duration::from_secs(3600));
        })
        .unwrap();
    health.collection(&waiting).unwrap();
    let stale_metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(
        stale_metrics
            .lines()
            .any(|line| line.starts_with("culprit_collector_schedule_overdue{") && line.ends_with(" 1")),
        "fresh attempts cannot refresh stale completion evidence"
    );
    health.collection(&event(CollectionStatus::Complete)).unwrap();
    let fresh_metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(
        fresh_metrics
            .lines()
            .any(|line| line.starts_with("culprit_collector_schedule_overdue{") && line.ends_with(" 0"))
    );
}

#[test]
fn an_expired_window_counts_the_history_it_lost_once_and_is_no_failure() {
    let health = health();
    let report = |stopped, gap: Option<(&str, &str)>| {
        let mut event = event(CollectionStatus::Incomplete(stopped));
        event.gap = gap.map(|(from, until)| TelemetryRange::TimeWindow {
            from: format!("2026-11-10T{from}Z"),
            until: format!("2026-11-10T{until}Z"),
        });
        health.collection(&event).unwrap();
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let read = |name: &str| {
            let prefix = format!("culprit_collector_schedule_{name}{{");
            let line = metrics.lines().find(|line| line.starts_with(&prefix)).unwrap();
            line.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap()
        };
        (read("lost_history_seconds_total"), read("failed"))
    };
    let expired = CollectionStop::RetentionGap;
    assert_eq!(report(expired, Some(("11:50:00", "11:52:00"))), (120, 0));
    // The next window skips a little more. Its first attempt fails, and the second one finds that it has expired too.
    assert_eq!(report(CollectionStop::TimedOut, Some(("11:52:00", "11:53:30"))), (210, 1));
    assert_eq!(report(expired, Some(("11:52:00", "11:54:00"))), (240, 1));
    assert_eq!(report(expired, None), (240, 1));
}

#[test]
fn delivery_only_disables_source_expectations_without_hiding_native_debt_or_fencing() {
    let health = health();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    health.with(|s| s.started = Instant::now() - Duration::from_secs(3600)).unwrap();
    assert!(!health.ready().unwrap());
    health.source_disabled().unwrap();
    assert!(health.ready().unwrap());
    let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(body.contains("culprit_collector_source_enabled 0"));
    assert!(body.lines().any(|line| line.starts_with("culprit_collector_schedule_overdue{") && line.ends_with(" 0")));
    health.outbox(&status(1)).unwrap();
    assert!(!health.ready().unwrap());
    health.outbox(&status(0)).unwrap();
    health.group_wait(&wait("private-group-canary", 2, None)).unwrap();
    assert!(!health.ready().unwrap());
}

#[cfg(test)]
/// Every group has one lost read, so its name stands for the observation too.
pub(super) fn wait(group: &str, minutes: u64, answer: Option<ReadEnd>) -> GroupWait {
    GroupWait {
        group: group.into(),
        connection: "private-connection-canary".into(),
        reason: WaitReason::MayStillRun { observation_id: group.into(), answer, unreadable: None },
        waited: Duration::from_secs(60 * minutes),
        resumes: None,
        next: Some(Duration::from_secs(60)),
    }
}

#[test]
fn a_group_that_waits_is_shown_with_its_age_and_next_check_until_it_goes_on() {
    let health = health();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    assert_eq!(health.readiness().unwrap(), (true, vec![]));
    let first = wait("private-group-canary", 2, Some(ReadEnd::Unknown(EndUnknown::Hidden)));
    health.group_wait(&first).unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    let (ready, lines) = health.readiness().unwrap();
    assert!(!ready && metrics.contains("culprit_collector_source_fenced 1\n"));
    let held = "culprit_collector_source_held_seconds{group=\"private-group-canary\",ends=\"when-confirmed\"} 12";
    assert!(metrics.contains(held) && !metrics.contains("culprit_collector_source_resumes_seconds"));
    assert!(metrics.contains("culprit_collector_source_next_check_seconds{group=\"private-group-canary\"} "));
    let [line] = &lines[..] else { panic!("one line for the group: {lines:?}") };
    assert!(
        line.starts_with("group-needs-operator: group private-group-canary: held 12") && line.contains(&first.reason()),
        "{line}"
    );
    // A second lost read of the same group is no second series.
    let reason = WaitReason::MayStillRun { observation_id: "second".into(), answer: None, unreadable: None };
    let second = GroupWait { reason, waited: Duration::from_secs(5), ..first.clone() };
    health.group_wait(&second).unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert_eq!(metrics.matches("culprit_collector_source_held_seconds{").count(), 1);
    health.group_wait(&GroupWait { next: None, ..second }).unwrap();
    assert!(!health.ready().unwrap());
    health.group_wait(&GroupWait { next: None, ..first }).unwrap();
    assert_eq!(health.readiness().unwrap(), (true, vec![]));
}

#[test]
fn a_wait_that_ends_by_itself_says_when_and_needs_nobody() {
    let inventory = Inventory(&[("first", "pool"), ("second", "server")]);
    let health = CollectorHealth::new(&inventory, "alpha").unwrap();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    let seen = || {
        let (ready, lines) = health.readiness().unwrap();
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let metric = |name: &str| {
            let line = metrics.lines().find_map(|line| line.strip_prefix(&format!("culprit_collector_source_{name}")));
            line.map(str::to_owned)
        };
        (ready, lines, metric("held_seconds"), metric("resumes_seconds"))
    };
    // Nobody could ever ask about this one, and it has waited for longer than an hour.
    let timed = GroupWait {
        resumes: Some(Duration::from_secs(300)),
        ..wait("pool", 90, Some(ReadEnd::Unknown(EndUnknown::Unnamed)))
    };
    health.group_wait(&timed).unwrap();
    let (ready, lines, held, resumes) = seen();
    assert!(ready && lines.len() == 1 && lines[0].starts_with("group-held: "), "{lines:?}");
    assert!(
        lines[0].trim_end().ends_with(&timed.resumption().unwrap()) && !lines[0].contains("acknowledge"),
        "{lines:?}"
    );
    assert!(timed.resumption().unwrap().contains("5 min"), "{:?}", timed.resumption());
    assert!(held.unwrap().starts_with("{group=\"pool\",ends=\"by-itself\"} 540"));
    assert!(["{group=\"pool\"} 300", "{group=\"pool\"} 299"].contains(&&*resumes.unwrap()));

    // A second lost read of the same group has no such limit, so somebody has to confirm its end.
    let reason = WaitReason::MayStillRun { observation_id: "second".into(), answer: None, unreadable: None };
    let untimed = GroupWait { reason, resumes: None, ..timed.clone() };
    health.group_wait(&untimed).unwrap();
    let (_, _, held, resumes) = seen();
    assert!(held.unwrap().starts_with("{group=\"pool\",ends=\"when-confirmed\"} ") && resumes.is_none());
    health.group_wait(&GroupWait { next: None, ..untimed }).unwrap();
    health.group_wait(&GroupWait { next: None, resumes: Some(Duration::ZERO), ..timed }).unwrap();
    assert_eq!(health.readiness().unwrap(), (true, vec![]));

    // Since then no read came back complete.
    let paused = GroupWait {
        reason: WaitReason::IncompleteReads,
        resumes: Some(Duration::from_secs(600)),
        next: Some(Duration::from_secs(600)),
        ..wait("pool", 0, None)
    };
    health.group_wait(&paused).unwrap();
    let (ready, lines, held, _) = seen();
    assert!(
        ready && lines[0].starts_with("group-held: ") && lines[0].trim_end().ends_with(&paused.reason()),
        "{lines:?}"
    );
    assert!(held.unwrap().contains("by-itself"));
    health.group_wait(&GroupWait { next: None, ..paused }).unwrap();
    assert_eq!(health.readiness().unwrap(), (true, vec![]));
}

#[test]
fn only_a_wait_that_needs_somebody_or_leaves_nothing_to_read_makes_the_collector_not_ready() {
    let running = Some(ReadEnd::Running);
    let unknown = |reason| Some(ReadEnd::Unknown(reason));
    for (minutes, answer, ready) in [
        // From before a restart, and about to be asked for the first time.
        (600, None, true),
        (59, running, true),
        (60, running, false),
        (59, unknown(EndUnknown::NoAnswer), true),
        (60, unknown(EndUnknown::NoAnswer), false),
        (59, unknown(EndUnknown::OtherProcess), true),
        (1, unknown(EndUnknown::Unsupported), false),
        (1, unknown(EndUnknown::Unnamed), false),
        (1, unknown(EndUnknown::Hidden), false),
    ] {
        let inventory = Inventory(&[("first", "pool"), ("second", "pool"), ("third", "server")]);
        let health = CollectorHealth::new(&inventory, "alpha").unwrap();
        health.initialized().unwrap();
        // The queue remembers the lost read as well.
        health.outbox(&status(1)).unwrap();
        health.group_wait(&wait("pool", minutes, answer)).unwrap();
        let (is_ready, lines) = health.readiness().unwrap();
        assert_eq!((is_ready, lines.len()), (ready, 1), "{answer:?} after {minutes} minutes");
        assert_eq!(lines[0].contains("culprit collect admission acknowledge"), !ready, "{lines:?}");
        // Now nothing is left that could be read.
        health.group_wait(&wait("server", 1, None)).unwrap();
        let (is_ready, lines) = health.readiness().unwrap();
        assert_eq!((is_ready, lines.len()), (false, 2));
        health.group_wait(&GroupWait { next: None, ..wait("server", 1, None) }).unwrap();
        assert_eq!(health.ready().unwrap(), ready);

        // Without a readable record no command helps, so the line sends to the log, which names the file.
        let mut unreadable = wait("pool", 1, unknown(EndUnknown::Unrecorded));
        let WaitReason::MayStillRun { unreadable: file, .. } = &mut unreadable.reason else { unreachable!() };
        *file = Some("private-file-canary".into());
        health.group_wait(&unreadable).unwrap();
        let (is_ready, lines) = health.readiness().unwrap();
        assert!(!is_ready && !lines[0].contains("acknowledge") && !lines[0].contains("canary"), "{lines:?}");
    }
}

#[test]
fn successful_capture_operations_do_not_claim_unavailable_native_sources_are_healthy() {
    let health = health();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    let mut captured = event(CollectionStatus::Complete);
    captured.native_coverage = Some(SourceState::Unavailable);
    health.collection(&captured).unwrap();
    assert!(health.ready().unwrap(), "the process can keep running and report a native coverage gap");
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(
        metrics
            .lines()
            .any(|line| line.starts_with("culprit_collector_schedule_completed_operations_total{")
                && line.ends_with(" 1"))
    );
    assert!(metrics.lines().any(|line| line.starts_with("culprit_collector_schedule_native_coverage{")
        && line.contains("state=\"unavailable\"")));
    assert!(!metrics.contains("state=\"collected\""));
}

#[test]
fn a_label_shows_the_name_without_its_password_and_keeps_the_line_whole() {
    let key = ("orders\"eu\\1".to_owned(), "nightly\nhistory".to_owned());
    let expected = r#"connection="Server=db1;Password=…",target="orders\"eu\\1",schedule="nightly\nhistory""#;
    assert_eq!(labels("Server=db1;Password=pa55", &key), expected);
}

#[test]
fn metadata_operations_cannot_refresh_or_replace_native_population_qualification() {
    let health = health();
    let mut captured = event(CollectionStatus::Complete);
    captured.native_coverage = Some(SourceState::Partial);
    health.collection(&captured).unwrap();
    health
        .with(|state| {
            state.schedules.values_mut().next().unwrap().last_native_observation =
                Some(Instant::now() - Duration::from_secs(3600));
        })
        .unwrap();
    let mut metadata = event(CollectionStatus::Complete);
    metadata.work = FleetWork::SkipCommitted;
    metadata.native_coverage = Some(SourceState::Collected);
    health.collection(&metadata).unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(metrics.contains("state=\"partial\""));
    assert!(!metrics.contains("state=\"collected\""));
    assert!(
        metrics.lines().any(|line| line.starts_with("culprit_collector_schedule_last_native_observation_age_seconds{")
            && line.ends_with(" 3600"))
    );
}

#[test]
fn a_query_history_says_how_many_definitions_rest_until_none_does() {
    let health = health();
    let resting = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let line = metrics.lines().find(|line| line.starts_with("culprit_collector_schedule_resting_definitions{"));
        line.map(str::to_owned)
    };
    let mut history = event(CollectionStatus::Complete);
    health.collection(&history).unwrap();
    assert_eq!(resting(), None, "other schedules have no such number");
    for (count, said) in [(Some(4), 4), (None, 4), (Some(0), 0)] {
        history.resting_definitions = count;
        health.collection(&history).unwrap();
        let line = resting().unwrap();
        assert!(line.ends_with(&format!("}} {said}")), "{line}");
        assert!(line.contains("connection=\"private-connection-canary\""), "{line}");
    }
}

#[test]
fn a_database_without_session_incidents_is_named_with_the_part_its_login_could_not_read() {
    let health = health();
    let untracked = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let line = metrics.lines().find(|line| line.starts_with("culprit_collector_schedule_untracked_sessions{"));
        line.map(str::to_owned)
    };
    let mut poll = event(CollectionStatus::Complete);
    health.collection(&poll).unwrap();
    assert_eq!(untracked(), None);
    poll.untracked_sessions =
        Some(culprit_protocol::UntrackedSessions { missing: MissingIdentity::Epoch, answer: None });
    health.collection(&poll).unwrap();
    let line = untracked().unwrap();
    assert!(line.ends_with(",missing=\"epoch\"} 1"), "{line}");
    assert!(line.contains("connection=\"private-connection-canary\""), "{line}");
    // Neither a failed poll nor work that reads no activity shows that sessions can be followed again.
    let mut metadata = event(CollectionStatus::Complete);
    metadata.work = FleetWork::SkipCommitted;
    for silent in [event(CollectionStatus::Incomplete(CollectionStop::SourceUnavailable)), metadata] {
        health.collection(&silent).unwrap();
        assert_eq!(untracked().as_ref(), Some(&line));
    }
    poll.untracked_sessions = None;
    health.collection(&poll).unwrap();
    assert_eq!(untracked(), None);
}

#[test]
fn connections_of_which_nothing_is_read_have_a_count_of_their_own() {
    let health = health();
    let unusable = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(!metrics.contains("private-unusable-canary"));
        metrics.lines().find(|line| line.starts_with("culprit_collector_unusable_connections")).unwrap().to_owned()
    };
    assert_eq!(unusable(), "culprit_collector_unusable_connections 0");
    let notice = SourceNotice::Unusable { connection: "private-unusable-canary".into(), cause: "It is gone.".into() };
    for _ in 0..2 {
        health.source_notice(&notice).unwrap();
        assert_eq!(unusable(), "culprit_collector_unusable_connections 1");
    }
    let right = SourceNotice::Usable { connection: "private-unusable-canary".into() };
    health.source_notice(&right).unwrap();
    assert_eq!(unusable(), "culprit_collector_unusable_connections 0");
}

#[test]
fn a_refused_read_is_a_monitoring_gap_that_is_told_once_until_the_server_answers() {
    let health = health();
    let gaps = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let count = metrics.lines().find_map(|line| line.strip_prefix("culprit_collector_monitoring_gaps "));
        count.unwrap().to_owned()
    };
    let needs = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        metrics
            .lines()
            .filter(|line| line.starts_with("culprit_collector_schedule_refused{"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let on = |release: &str| {
        let mut refused = event(CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
        let error = SourceRefusal::unapproved_release(release, &["MySQL 8.4"]).into_error();
        refused.diagnostic = error.diagnostic().cloned();
        refused
    };
    let timeout = event(CollectionStatus::Incomplete(CollectionStop::TimedOut));
    assert_eq!((health.collection(&timeout).unwrap(), gaps()), (None, "0".into()));
    let gap = health.collection(&on("MySQL 8.0")).unwrap().unwrap();
    assert_eq!((gap.reason, gap.recipe_id.as_deref()), (MonitoringGapReason::Refused, Some("private-schedule-canary")));
    assert!(gap.cause.unwrap().contains("MySQL 8.0"));
    for silent in [on("MySQL 8.0"), timeout] {
        assert_eq!((health.collection(&silent).unwrap(), gaps()), (None, "1".into()));
        let [refused] = needs().try_into().unwrap();
        assert!(refused.ends_with(",reason=\"unapproved-release\",needs=\"MySQL 8.4\"} 1"), "{refused}");
    }
    let another = health.collection(&on("MySQL 9.0")).unwrap().unwrap();
    assert!(another.cause.unwrap().contains("MySQL 9.0"));
    assert_eq!((health.collection(&event(CollectionStatus::Complete)).unwrap(), gaps()), (None, "0".into()));
    assert!(needs().is_empty());
    assert!(health.collection(&on("MySQL 9.0")).unwrap().is_some());
}

/// Nothing is wrong with a server on which nobody has set up what one read needs. The same right that is missing for any other
/// read is a fault.
#[test]
fn what_nobody_has_set_up_yet_is_named_once_and_is_no_failure() {
    let words = culprit_model::catalog_key!("collection.read_refused.not_set_up");
    let waits = SourceRefusal::not_set_up("SEE LOG", words);
    let lacks = SourceRefusal::missing_right(&[culprit_model::error::DeclaredRight::everywhere("SEE LOG")]);
    for (refusal, status, reason, is_fault) in [
        (waits, CollectionStatus::Complete, "not-set-up", false),
        (lacks, CollectionStatus::Incomplete(CollectionStop::SourceUnavailable), "missing-right", true),
    ] {
        let health = health();
        let mut refused = event(status);
        refused.native_coverage = (!is_fault).then_some(SourceState::Unavailable);
        refused.diagnostic = refusal.clone().into_error().diagnostic().cloned();
        let gap = health.collection(&refused).unwrap().unwrap();
        assert_eq!((gap.reason, gap.cause), (MonitoringGapReason::Refused, Some(refusal.message().render())));
        assert!(health.collection(&refused).unwrap().is_none(), "it is named once");
        // So long that an answer would have come from any other read.
        health.state.lock().unwrap().schedules.values_mut().for_each(|schedule| {
            let long_ago = Instant::now() - schedule.maximum_silence * 2;
            schedule.last_complete = schedule.last_complete.map(|_| long_ago);
        });
        health.state.lock().unwrap().started = Instant::now() - Duration::from_secs(3_600);
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let of = |name: &str| {
            let prefix = format!("culprit_collector_schedule_{name}{{");
            metrics.lines().find(|line| line.starts_with(&prefix)).unwrap_or_else(|| panic!("no {name}: {metrics}"))
        };
        for name in ["failed", "overdue"] {
            assert!(of(name).ends_with(if is_fault { "} 1" } else { "} 0" }), "{}", of(name));
        }
        assert!(of("refused").ends_with(&format!(",reason=\"{reason}\",needs=\"SEE LOG\"}} 1")), "{}", of("refused"));
        assert_eq!(metrics.contains("culprit_collector_failure_diagnostics_total{"), is_fault);
        assert!(health.collection(&event(CollectionStatus::Complete)).unwrap().is_none());
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(!metrics.contains("culprit_collector_schedule_refused{"), "somebody has set it up");
    }
}

#[test]
fn the_latest_delay_of_a_first_follow_up_is_shown_for_its_recipe_until_the_next_one() {
    let health = health();
    let delays = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let lines = metrics.lines().filter(|line| line.starts_with("culprit_collector_followup_delay_milliseconds{"));
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    let mut followup = event(CollectionStatus::Complete);
    followup.schedule = "private-recipe-canary".into();
    health.collection(&followup).unwrap();
    assert!(delays().is_empty());
    for (delay, shown) in [(Some(3_200), " 3200"), (None, " 3200"), (Some(900), " 900")] {
        followup.followup_delay_ms = delay;
        health.collection(&followup).unwrap();
        let [line] = delays().try_into().unwrap();
        assert!(line.ends_with(shown) && line.contains("schedule=\"private-recipe-canary\""), "{line}");
    }
    followup.target = "unknown".into();
    health.collection(&followup).unwrap();
    assert_eq!(delays().len(), 1);
}

#[test]
fn the_time_of_all_work_is_added_up_by_its_parts() {
    let health = health();
    let reached = WorkTimes {
        rested: Some(PoolRest { ms: 13_000, postponed_ms: 7, reason: RestReason::Cpu }),
        waited_ms: 100,
        analysis_ms: 20,
        prepared_ms: 3,
        started_ms: Some(4),
        source_ms: Some(1_000),
        stored_ms: Some(0),
    };
    let refused = WorkTimes { rested: None, started_ms: None, source_ms: None, stored_ms: None, ..reached };
    for times in [reached, refused] {
        health.collection(&FleetCollectionEvent { times, ..event(CollectionStatus::Complete) }).unwrap();
    }
    health
        .collection(&FleetCollectionEvent {
            target: "unknown".into(),
            times: reached,
            ..event(CollectionStatus::Complete)
        })
        .unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    let lines = metrics.lines().filter_map(|line| line.strip_prefix("culprit_collector_work_milliseconds_total"));
    let line = |(part, sum)| format!("{{connection=\"private-connection-canary\",part=\"{part}\"}} {sum}");
    let parts = [
        ("analysis", 40),
        ("prepared", 6),
        ("rested", 13_000),
        ("source", 1_000),
        ("started", 4),
        ("stored", 0),
        ("waited", 200),
    ];
    assert_eq!(lines.collect::<Vec<_>>(), parts.map(line));
}

#[test]
fn work_that_ended_early_is_counted_by_its_reason() {
    let health = health();
    let stops = || {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let lines = metrics.lines().filter_map(|line| line.strip_prefix("culprit_collector_stopped_operations_total"));
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    health.collection(&event(CollectionStatus::Complete)).unwrap();
    assert!(stops().is_empty());
    let late = event(CollectionStatus::Incomplete(CollectionStop::AdmissionExpired));
    let mut followup = late.clone();
    followup.schedule = "private-recipe-canary".into();
    let mut unknown = late.clone();
    unknown.target = "unknown".into();
    for stopped in [late, followup, unknown, event(CollectionStatus::Incomplete(CollectionStop::TimedOut))] {
        health.collection(&stopped).unwrap();
    }
    let line = |reason, count| format!("{{connection=\"private-connection-canary\",reason=\"{reason}\"}} {count}");
    assert_eq!(stops(), [line("admission-expired", 2), line("timed-out", 1)]);
}

#[test]
fn every_refused_follow_up_is_counted_also_when_the_log_has_nothing_new_to_say() {
    use culprit_protocol::RefusedFollowup;
    let health = health();
    let mut refused = event(CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
    refused.schedule = "private-recipe-canary".into();
    for (attempts, repeated) in [(1, false), (2, true), (3, true)] {
        refused.refused_followup = Some(RefusedFollowup { rest_hours: 1, missing_right: None, repeated });
        health.collection(&refused).unwrap();
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        let mut lines = metrics.lines().filter(|line| line.starts_with("culprit_collector_followup_"));
        let line = lines.next().unwrap();
        assert!(line.starts_with("culprit_collector_followup_refused_total{"), "{line}");
        assert!(
            line.contains("schedule=\"private-recipe-canary\"") && line.ends_with(&format!(" {attempts}")),
            "{line}"
        );
        assert_eq!(lines.next(), None, "no poll led to it, so it has no delay");
        let stopped = "culprit_collector_stopped_operations_total{connection=\"private-connection-canary\",";
        let stopped = format!("{stopped}reason=\"source-unavailable\"}} {attempts}\n");
        assert!(metrics.contains(&stopped), "the docs say that both count it: {metrics}");
    }
}

#[test]
fn missing_native_evidence_on_a_later_capture_is_unknown_instead_of_reusing_old_healthy_scope() {
    let health = health();
    let mut captured = event(CollectionStatus::Complete);
    captured.native_coverage = Some(SourceState::Collected);
    health.collection(&captured).unwrap();
    health.collection(&event(CollectionStatus::Incomplete(CollectionStop::SourceUnavailable))).unwrap();
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(!metrics.lines().any(|line| line.starts_with("culprit_collector_schedule_native_coverage{")));
    assert!(metrics.contains("last_native_observation_age_seconds"), "the original observation clock remains visible");
}

#[test]
fn standard_enrollment_health_keeps_the_existing_successful_schedule_and_gap_counts_separate() {
    let health = health();
    let summary = MonitoringEnrollmentSummary {
        assigned_targets: 1,
        explicit_schedules: 1,
        automatic: vec![],
        gaps: vec![],
        omitted_gaps: 0,
    };
    health.enrollment(Some(&ONE), "alpha", &summary).unwrap();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    health.collection(&event(CollectionStatus::Complete)).unwrap();
    assert!(health.ready().unwrap());
    health
        .with(|state| {
            assert_eq!(state.monitoring_gaps, 0);
            assert_eq!(state.schedules.values().next().unwrap().complete, 1);
        })
        .unwrap();
}

#[test]
fn wire_locators_are_validated_and_failure_metrics_have_a_cardinality_cap() {
    let health = health();
    // Leave room for the normalized unknown, one valid wire locator and the last allowed series.
    health
        .with(|state| {
            state.failure_diagnostics.extend((0..MAX_FAILURE_DIAGNOSTICS - 3).map(|i| {
                (
                    FailureLabels {
                        operation: "collection",
                        locator: format!("fixture.seed{i}"),
                        class: "",
                        storage_code: None,
                    },
                    1,
                )
            }));
        })
        .unwrap();
    let mut wire = serde_json::to_value(event(CollectionStatus::Incomplete(CollectionStop::InvalidPage))).unwrap();
    let mut record = |locator: serde_json::Value| {
        wire["diagnostic"] = serde_json::json!({ "locator": locator });
        let event: FleetCollectionEvent = serde_json::from_value(wire.clone()).unwrap();
        health.collection(&event).unwrap();
        event
    };
    for bad in [
        serde_json::json!("hostile\nprivate/path"),
        serde_json::json!("a.a".repeat(43)),
        serde_json::json!("core::fleet:0001"),
        serde_json::json!("core::fleet:4294967296"),
        serde_json::json!({"private": "hostile"}),
        serde_json::Value::Null,
    ] {
        let event = record(bad);
        assert_eq!(event.diagnostic.unwrap().locator_in_test(), Some("unknown"));
    }
    let valid = record(serde_json::json!("core::fleet:42"));
    assert_eq!(valid.diagnostic.unwrap().locator_in_test(), Some("core::fleet:42"));

    record(serde_json::json!("fixture.last"));
    record(serde_json::json!("fixture.excess1"));
    record(serde_json::json!("fixture.excess2"));
    record(serde_json::json!("core::fleet:42"));
    let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert_eq!(
        body.lines().filter(|line| line.starts_with("culprit_collector_failure_diagnostics_total{")).count(),
        MAX_FAILURE_DIAGNOSTICS
    );
    assert!(body.contains("culprit_collector_failure_diagnostics_overflow_total 2\n"));
    assert!(body.contains("locator=\"fixture.last\",class=\"\"} 1\n"));
    assert!(body.contains("locator=\"core::fleet:42\",class=\"\"} 2\n"));
    assert!(body.contains("locator=\"unknown\",class=\"\"} 6\n"));
    assert!(!body.contains("fixture.excess"));
    assert!(!body.contains("hostile"));
}
