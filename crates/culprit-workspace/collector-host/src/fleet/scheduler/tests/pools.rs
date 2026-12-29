use super::*;

fn poll() -> FleetSchedule {
    let mut poll = inventory().targets.remove(0).schedules.remove(0);
    poll.budget = CollectionBudget {
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        max_queries: 12,
        ..Default::default()
    };
    poll
}

pub(in crate::fleet::scheduler) fn history() -> FleetSchedule {
    FleetSchedule {
        id: "history".into(),
        collection: ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 },
        every_seconds: 120,
        jitter_seconds: 0,
        budget: CollectionBudget { total_timeout_ms: 15_000, statement_timeout_ms: 1_500, ..Default::default() },
    }
}

#[test]
fn background_admission_protects_the_next_poll_without_spinning_or_charging_another_pools_rest() {
    for (group, last_start) in [("shared", 38), ("independent", 40)] {
        let mut fleet = inventory();
        fleet.targets.truncate(2);
        fleet.targets[0].schedules = vec![poll()];
        fleet.targets[1].admission_group = group.into();
        // A read that isn't late yet when the poll is due.
        fleet.targets[1].schedules = vec![FleetSchedule { every_seconds: 300, ..history() }];
        for late in [false, true] {
            let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
            assert_eq!(scheduled(scheduler.take(Duration::ZERO).unwrap().unwrap()).target, "a");
            scheduler.finish(seconds(2), Outcome::Complete).unwrap();
            let at = seconds(last_start) + Duration::from_millis(u64::from(late));
            let expected = if late { seconds(62) - at } else { Duration::ZERO };
            assert_eq!(scheduler.wait(at), expected);
            assert_eq!(scheduler.take(at).unwrap().is_none(), late);
            if late {
                assert_eq!(scheduled(scheduler.take(seconds(62)).unwrap().unwrap()).target, "a");
            }
        }
    }
}

#[test]
fn settled_background_rest_uses_the_largest_observed_cost_with_a_bounded_delay() {
    let mut fleet = inventory();
    fleet.targets.truncate(2);
    for target in &mut fleet.targets {
        target.schedules = vec![history()];
    }
    for (elapsed, statements, bytes, cpu_ms, logical_reads, delay) in [
        (1, 1, None, None, None, 2),
        (3, 80, None, None, None, 8),
        (3, 40, Some(40 * 1024 * 1024 + 1), None, None, 6),
        (10, 40, Some(24 * 1024 * 1024), Some(40), None, 10),
        (3, 10, None, Some(201), Some(100), 11),
        (3, 10, None, Some(5), Some(40_001), 9),
        (3, 10, None, Some(u64::MAX), Some(u64::MAX), 60),
    ] {
        let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
        scheduler.take(Duration::ZERO).unwrap().unwrap();
        let finished = seconds(elapsed);
        let cost = culprit_protocol::read_metrics::ReadCost { statements, bytes, cpu_ms, logical_reads };
        scheduler.settle(finished, Outcome::More, cost, &LoadCheck::default()).unwrap();
        assert_eq!(scheduler.wait(finished), seconds(delay));
    }
}

#[test]
fn overdue_history_counters_get_a_turn_between_top_query_batches() {
    let mut fleet = inventory();
    fleet.targets.truncate(2);
    for target in &mut fleet.targets {
        target.schedules = vec![history()];
    }
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let counters = scheduled(scheduler.take(Duration::ZERO).unwrap().unwrap()).target;
    scheduler.finish(seconds(1), Outcome::More).unwrap();

    // The other database already has counters. Its most expensive queries go first while the next
    // regular read is still looking for an opening.
    for at in [30, 70, 110, 150, 190, 230, 270] {
        let job = scheduled(scheduler.take(seconds(at)).unwrap().unwrap());
        assert_ne!(job.target, counters);
        scheduler.finish(seconds(at + 1), Outcome::ContinueBatch(NextBatch::TopQueries)).unwrap();
    }
    let next = scheduled(scheduler.take(seconds(310)).unwrap().unwrap());
    assert_eq!(next.target, counters);
}

#[test]
fn only_a_settled_single_lane_history_batch_can_resume_early() {
    let mut fleet = inventory();
    fleet.targets.truncate(1);
    fleet.targets[0].schedules = vec![history()];
    for (outcome, wait) in [
        (Outcome::ContinueBatch(NextBatch::Rest), 30),
        (Outcome::More, 120),
        (Outcome::Failed, 120),
        // It hasn't failed, so it goes on as soon as the pool may be asked again.
        (Outcome::Pressure, 60),
    ] {
        let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
        scheduler.take(Duration::ZERO).unwrap().unwrap();
        scheduler.finish(seconds(2), outcome).unwrap();
        assert_eq!(scheduler.wait(seconds(2)), seconds(wait));
    }
    // The costliest queries are tried again after a minute instead of a whole period, and twice as long each time.
    for (next, waits) in [(NextBatch::TopQueries, [60, 120]), (NextBatch::Rest, [120, 240])] {
        let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
        let mut now = Duration::ZERO;
        let outcomes = [Outcome::ContinueBatch(next), Outcome::Failed, Outcome::Failed, Outcome::ContinueBatch(next)];
        for (outcome, wait) in outcomes.into_iter().zip([30, waits[0], waits[1], 30]) {
            scheduler.take(now).unwrap().unwrap();
            scheduler.finish(now, outcome).unwrap();
            assert_eq!(scheduler.wait(now), seconds(wait), "{next:?}");
            now += seconds(wait);
        }
    }
    fleet.targets[0].schedules[0].collection =
        ScheduledCollection::QueryHistory { lookback_seconds: 86_400, reconcile_seconds: 7_200 };
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    scheduler.take(Duration::ZERO).unwrap().unwrap();
    scheduler.finish(seconds(2), Outcome::ContinueBatch(NextBatch::Rest)).unwrap();
    assert_eq!(scheduler.wait(seconds(2)), seconds(120));
}

pub(in crate::fleet::scheduler) fn pool_member(index: usize, group: &str) -> FleetTarget {
    let mut schedules = vec![
        poll(),
        FleetSchedule {
            id: "deadlocks".into(),
            collection: ScheduledCollection::DeadlockHistory { window_seconds: 3600, overlap_seconds: 0 },
            ..poll()
        },
        history(),
    ];
    for (dataset, period) in [
        (SnapshotDataset::Operational, 300),
        (SnapshotDataset::Settings, 300),
        (SnapshotDataset::CurrentRequestWork, 900),
        (SnapshotDataset::Statistics, 3600),
        (SnapshotDataset::Tables, 21_600),
        (SnapshotDataset::Columns, 21_600),
        (SnapshotDataset::Indexes, 21_600),
        (SnapshotDataset::ForeignKeys, 21_600),
        (SnapshotDataset::Objects, 21_600),
        (SnapshotDataset::Partitions, 21_600),
        (SnapshotDataset::Triggers, 21_600),
    ] {
        schedules.push(FleetSchedule {
            id: format!("snapshot-{}", schedules.len()),
            collection: ScheduledCollection::Snapshot { dataset },
            every_seconds: period,
            ..history()
        });
    }
    FleetTarget {
        id: index.to_string(),
        connection: index.to_string(),
        admission_group: group.into(),
        shard: "one".into(),
        subject: CollectionSubject::Database,
        schedules,
    }
}

fn three_pools() -> FleetInventory {
    FleetInventory {
        targets: ["west", "west", "north", "east", "east"]
            .into_iter()
            .enumerate()
            .map(|(index, group)| pool_member(index, group))
            .collect(),
    }
}

#[test]
fn unavailable_deadlock_reads_back_off_individually_without_starving_five_activity_polls() {
    let mut fleet = three_pools();
    for target in &mut fleet.targets {
        target.schedules.truncate(3);
    }
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let mut starts = BTreeMap::<_, Vec<Duration>>::new();
    while now < seconds(360) {
        now += scheduler.wait(now);
        let job = scheduled(scheduler.take(now).unwrap().unwrap());
        starts.entry((job.target, job.schedule.id.clone())).or_default().push(now);
        let outcome = match job.schedule.collection {
            ScheduledCollection::DeadlockHistory { .. } => Outcome::ReadUnavailable,
            _ => Outcome::Complete,
        };
        now += seconds(1);
        scheduler.finish(now, outcome).unwrap();
    }
    for target in fleet.targets {
        let starts_for = |name: &str| &starts[&(target.id.clone(), name.to_owned())];
        let activity = starts_for("live");
        assert!(activity[0] <= seconds(30));
        assert!(activity.len() >= 5);
        assert!(activity.windows(2).all(|pair| pair[1] - pair[0] <= seconds(75)));
        assert!(starts_for("history")[0] < seconds(60));
        let retries = starts_for("deadlocks");
        assert_eq!(retries.len(), 3);
        assert!(retries[1] - retries[0] >= seconds(60));
        assert!(retries[2] - retries[1] >= seconds(120));
    }
}

#[test]
fn evenly_staggered_incident_clocks_reopen_space_for_queued_history() {
    let mut fleet = three_pools();
    for target in &mut fleet.targets {
        target.schedules.retain(|job| !matches!(job.collection, ScheduledCollection::Snapshot { .. }));
    }
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut last_poll = BTreeMap::new();
    let mut history = std::collections::BTreeSet::new();
    let mut now = Duration::ZERO;
    while now < seconds(600) {
        // A slow first sweep spreads the ten polls evenly. No 22-second opening
        // remains if their exact relative phases are repeated forever.
        now = if last_poll.len() < 10 { seconds(last_poll.len() as u64 * 6) } else { now + scheduler.wait(now) };
        let job = scheduled(scheduler.take(now).unwrap().unwrap());
        if ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident {
            if let Some(previous) = last_poll.insert(job.key, now) {
                assert!((seconds(60)..=seconds(75)).contains(&(now - previous)), "{previous:?} to {now:?}");
            }
        } else {
            history.insert(job.target);
        }
        now += seconds(2);
        scheduler.finish(now, Outcome::Complete).unwrap();
    }
    assert_eq!(history.len(), fleet.targets.len(), "{history:?}");
}

#[test]
fn five_databases_in_three_pools_keep_their_turns_during_history_backlog_and_slow_snapshots() {
    let fleet = three_pools();
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let mut starts = BTreeMap::<_, Vec<Duration>>::new();
    while now < seconds(1_800) {
        now += scheduler.wait(now);
        let job = scheduled(scheduler.take(now).unwrap().expect("wait must identify runnable work"));
        let times = starts.entry((job.target.clone(), job.schedule.id.clone())).or_default();
        times.push(now);
        let (cost, outcome) = match job.schedule.collection {
            ScheduledCollection::QueryHistory { .. } if times.len() % 3 == 1 => (1, Outcome::More),
            ScheduledCollection::QueryHistory { .. } if times.len() % 3 == 2 => {
                (4, Outcome::ContinueBatch(NextBatch::Rest))
            }
            ScheduledCollection::Snapshot { .. } if job.target == "0" => (8, Outcome::Complete),
            _ => (2, Outcome::Complete),
        };
        now += seconds(cost);
        scheduler.finish(now, outcome).unwrap();
    }
    for target in &fleet.targets {
        for schedule in &target.schedules {
            let times = &starts[&(target.id.clone(), schedule.id.clone())];
            if ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident {
                assert!(times.len() >= 24, "{times:?}");
                assert!(
                    times.windows(2).all(|pair| (seconds(60)..=seconds(75)).contains(&(pair[1] - pair[0]))),
                    "{times:?}"
                );
            }
            if matches!(schedule.collection, ScheduledCollection::QueryHistory { .. }) {
                assert!(times[1] + seconds(4) <= seconds(300), "{times:?}");
                assert!(times.len() >= 10, "{times:?}");
                assert!(times.windows(2).all(|pair| pair[1] - pair[0] <= seconds(300)), "{times:?}");
            }
        }
    }
}

/// A late read needs no opening, so each one could make a poll wait. Only the turn that a pool owes goes before a poll.
#[test]
fn a_due_poll_waits_for_one_late_read_at_most() {
    let one_pool = FleetInventory { targets: (0..3).map(|index| pool_member(index, "shared")).collect() };
    let is_poll = |schedule: &FleetSchedule| ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident;
    for (pools, fleet) in [(1, one_pool), (3, busy_shard())] {
        for elapsed in [4, 14] {
            let case = format!("{pools} pools, reads of {elapsed} s");
            let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
            let (mut now, mut chosen_from_several) = (Duration::ZERO, 0);
            let mut waits = BTreeMap::<_, usize>::new();
            while now < seconds(3_600) {
                now += scheduler.wait(now);
                let deadlines = scheduler.deadlines(now, &|_| true);
                let ready = scheduler.jobs.iter().map(|job| (job, scheduler.periodic_ready_at(job)));
                let (polls, others) = ready.partition::<Vec<_>, _>(|(job, _)| is_poll(&job.job.schedule));
                let polls = polls.into_iter().map(|(job, at)| (job.job.key.clone(), at)).collect::<Vec<_>>();
                let others = others.into_iter().filter(|(_, at)| *at <= now);
                let ranks = others.map(|(job, _)| (job.job.key.clone(), deadlines.rank(job, now)));
                let ranks = ranks.collect::<BTreeMap<_, _>>();

                let job = scheduled(scheduler.take(now).unwrap().expect("wait must identify runnable work"));
                now += seconds(if is_poll(&job.schedule) { 2 } else { elapsed });
                scheduler.finish(now, Outcome::Complete).unwrap();
                match ranks.get(&job.key) {
                    None => _ = waits.remove(&job.key),
                    Some(Rank::Owed) => {}
                    Some(rank) => {
                        let late = ranks.values().filter(|other| **other == Rank::Late).count();
                        chosen_from_several += usize::from(*rank == Rank::Late && late > 1);
                        for (poll, _) in polls.into_iter().filter(|(_, at)| *at < now) {
                            let reads = waits.entry(poll).or_default();
                            *reads += 1;
                            assert_eq!(*reads, 1, "{case}: a poll also waits for {} until {now:?}", job.schedule.id);
                        }
                    }
                }
            }
            assert!(chosen_from_several >= 30, "{case}: {chosen_from_several}");
        }
    }
}

// The scheduling cost of a long queue is independent of the database engine.
// Two incident timers, one history reader and twenty other jobs per member.
pub(in super::super) fn busy_shard() -> FleetInventory {
    let mut fleet = three_pools();
    for target in &mut fleet.targets {
        target.schedules.push(FleetSchedule {
            id: "resources".into(),
            collection: ScheduledCollection::ResourceHistory { window_seconds: 3600, overlap_seconds: 0 },
            every_seconds: 480,
            ..history()
        });
        for (dataset, period) in [
            (SnapshotDataset::Cleanup, 480),
            (SnapshotDataset::StatementCounters, 480),
            (SnapshotDataset::Replication, 480),
            (SnapshotDataset::MaintenanceProgress, 480),
            (SnapshotDataset::StatementDefinitions, 480),
            (SnapshotDataset::Jobs, 480),
            (SnapshotDataset::RetainedPlans, 3600),
            (SnapshotDataset::CheckConstraints, 21_600),
        ] {
            target.schedules.push(FleetSchedule {
                id: format!("snapshot-{}", target.schedules.len()),
                collection: ScheduledCollection::Snapshot { dataset },
                every_seconds: period,
                ..history()
            });
        }
    }
    fleet
}

#[test]
fn four_denied_databases_leave_the_authorized_member_time_for_every_poll_and_history_stage() {
    let fleet = busy_shard();
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let mut starts = BTreeMap::<_, Vec<Duration>>::new();
    while now < seconds(900) {
        now += scheduler.wait(now);
        let job = scheduled(scheduler.take(now).unwrap().unwrap());
        let times = starts.entry((job.target.clone(), job.schedule.id.clone())).or_default();
        times.push(now);
        let history = matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. });
        let outcome = if job.target != "0" {
            let code = if job.target == "1" { ErrorCode::PermissionDenied } else { ErrorCode::NotFound };
            let stopped = CollectionStop::from_error(&culprit_model::Error::new(code, String::new()));
            let refusal = Outcome::after_stop(stopped, Some(code), Some(SourceWorkState::Quiescent));
            assert!(matches!(refusal, Outcome::ReadUnavailable));
            refusal
        } else if history {
            match times.len() {
                1 => Outcome::More,
                2 | 3 => Outcome::ContinueBatch(NextBatch::Rest),
                _ => Outcome::Complete,
            }
        } else {
            Outcome::Complete
        };
        now += seconds(1);
        scheduler.finish(now, outcome).unwrap();
    }

    for target in &fleet.targets {
        let starts_for = |name: &str| &starts[&(target.id.clone(), name.to_owned())];
        for poll in ["live", "deadlocks"] {
            let times = starts_for(poll);
            if target.id == "0" {
                assert!(times.len() >= 12, "{times:?}");
                assert!(
                    times.windows(2).all(|pair| (seconds(60)..=seconds(75)).contains(&(pair[1] - pair[0]))),
                    "{times:?}"
                );
            } else {
                assert!(times.len() >= 3 && times.len() <= 5, "{times:?}");
                assert!(times[2] - times[1] >= seconds(120));
            }
        }
        if target.id == "0" {
            let history = starts_for("history");
            assert!(history.len() >= 4 && history[3] < seconds(480), "{history:?}");
            for schedule in &target.schedules {
                assert!(!starts_for(&schedule.id).is_empty());
            }
        }
    }
}

/// A read that has ended says little about the pool, whether nobody can use its page, it was too slow, its table has just
/// changed or its statement failed. It cost what it cost, so the reads behind it wait for the measured rest, but no poll of a
/// neighbour waits for it.
#[test]
fn a_background_read_that_ends_without_a_result_delays_its_own_job_and_no_poll_in_its_pool() {
    for stop in [
        CollectionStop::InvalidPage,
        CollectionStop::TimedOut,
        CollectionStop::SourceChanged,
        CollectionStop::SourceUnavailable,
    ] {
        two_hours_beside_a_broken_read(stop);
    }
}

fn two_hours_beside_a_broken_read(stop: CollectionStop) {
    let fleet = busy_shard();
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let mut starts = BTreeMap::<_, Vec<Duration>>::new();
    let mut costly_until = Duration::ZERO;
    while now < seconds(7_200) {
        now += scheduler.wait(now);
        let job = scheduled(scheduler.take(now).unwrap().expect("wait must identify runnable work"));
        starts.entry((job.target.clone(), job.schedule.id.clone())).or_default().push(now);
        let is_poll = ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident;
        assert!(is_poll || job.resource != "west" || now >= costly_until, "the server rests as measured");
        let is_broken = job.target == "0"
            && match &job.schedule.collection {
                ScheduledCollection::QueryHistory { .. } => true,
                ScheduledCollection::Snapshot { dataset } => {
                    [SnapshotDataset::Objects, SnapshotDataset::Columns, SnapshotDataset::Cleanup].contains(dataset)
                }
                _ => false,
            };
        let (elapsed, cpu_ms, outcome) = if is_broken {
            let settled = Some(SourceWorkState::Quiescent);
            (5, 1_300, Outcome::after_stop(stop, Some(ErrorCode::QueryFailed), settled))
        } else {
            (if is_poll { 2 } else { 4 }, 40, Outcome::Complete)
        };
        now += seconds(elapsed);
        if is_broken {
            costly_until = now + seconds(60);
        }
        let observed = ReadCost { cpu_ms: Some(cpu_ms), ..Default::default() };
        scheduler.settle(now, outcome, observed, &LoadCheck::default()).unwrap();
    }
    let mut late = BTreeMap::new();
    for target in &fleet.targets {
        for poll in ["live", "deadlocks"] {
            let times = &starts[&(target.id.clone(), poll.to_owned())];
            let gaps = times.windows(2).map(|pair| (pair[1] - pair[0]).as_secs());
            let long = gaps.filter(|gap| !(60..=75).contains(gap)).collect::<Vec<_>>();
            if !long.is_empty() {
                late.insert((&target.id, poll), long);
            }
        }
    }
    assert!(late.is_empty(), "{stop:?}: {late:?}");
    // The broken export is tried again, each time after a longer wait, up to 15 minutes.
    let retries = &starts[&("0".to_owned(), "history".to_owned())];
    let waits = retries.windows(2).map(|pair| (pair[1] - pair[0]).as_secs()).collect::<Vec<_>>();
    assert!(waits.len() >= 7, "{waits:?}");
    for (wait, least) in waits.iter().zip([120, 240, 480].into_iter().chain(std::iter::repeat(900))) {
        assert!(*wait >= least && *wait <= least + 300, "{waits:?}");
    }
}

#[test]
fn a_cold_hour_with_measured_rest_still_leaves_room_for_incidents_and_every_queue() {
    let fleet = busy_shard();
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let mut starts = BTreeMap::<_, Vec<Duration>>::new();
    // The costliest queries of the two databases in a pool go before everything but the polls. Each has four batches
    // of 3 seconds with 6 of rest, and a capture of 12 seconds with 60 of rest.
    let top_queries = seconds(2 * (4 * (3 + 6) + 12 + 60));
    while now < seconds(3600) + top_queries {
        now += scheduler.wait(now);
        let job = scheduled(scheduler.take(now).unwrap().expect("wait must identify runnable work"));
        let times = starts.entry((job.target.clone(), job.schedule.id.clone())).or_default();
        times.push(now);
        // All five databases close together with a cold cache. Publish priority
        // definitions after four batches, drain another 14 and refresh changed revisions.
        let (elapsed, cpu_ms, outcome) = match job.schedule.collection {
            ScheduledCollection::QueryHistory { .. } => match times.len() {
                1 => (2, 200, Outcome::More),
                2 => (10, 1_900, Outcome::ContinueBatch(NextBatch::TopQueries)),
                3..=6 => (3, 110, Outcome::ContinueBatch(NextBatch::TopQueries)),
                8..=10 => (3, 110, Outcome::ContinueBatch(NextBatch::Rest)),
                7 => (12, 1_300, Outcome::ContinueBatch(NextBatch::Rest)),
                11..=21 => (5, 160, Outcome::ContinueBatch(NextBatch::Rest)),
                22 => (15, 1_300, Outcome::ContinueBatch(NextBatch::Rest)),
                23 => (3, 110, Outcome::ContinueBatch(NextBatch::Rest)),
                24 => (15, 1_300, Outcome::Complete),
                _ => (2, 200, Outcome::Complete),
            },
            ScheduledCollection::Snapshot { .. } if job.target == "0" => (4, 200, Outcome::Complete),
            _ => (2, 40, Outcome::Complete),
        };
        let observed = culprit_protocol::read_metrics::ReadCost { cpu_ms: Some(cpu_ms), ..Default::default() };
        now += seconds(elapsed);
        scheduler.settle(now, outcome, observed, &LoadCheck::default()).unwrap();
    }
    for target in &fleet.targets {
        for schedule in &target.schedules {
            let times = starts
                .get(&(target.id.clone(), schedule.id.clone()))
                .unwrap_or_else(|| panic!("no turn for {} {}", target.id, schedule.id));
            let first_window = seconds(u64::from(schedule.every_seconds) * 2) + top_queries;
            assert!(times[0] <= first_window, "late first turn for {} {}: {times:?}", target.id, schedule.id);
            if ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident {
                assert!(times.len() >= 48);
                assert!(times.windows(2).all(|p| p[1] - p[0] <= seconds(75)), "{times:?}");
            }
            if matches!(schedule.collection, ScheduledCollection::QueryHistory { .. }) {
                // The second turn reads the counters, after the costliest queries of the other database. The seventh
                // publishes the costliest queries.
                assert!(times[1] <= seconds(360) + top_queries / 2, "{times:?}");
                assert!(times[6] <= seconds(900), "{times:?}");
                assert!(times.len() >= 24 && times[23] + seconds(15) <= seconds(3300), "{times:?}");
            }
        }
    }
}

const BUSY_HOURS: Duration = Duration::from_secs(12 * 3600);

/// When each read started, by database and schedule. The busiest database needs 20 batches for an hour of query history,
/// and 54 at three times the `load`. The seventh publishes the costliest queries.
fn busy_hours(fleet: &FleetInventory, load: usize, poll_cpu_ms: u64) -> BTreeMap<(String, String), Vec<Duration>> {
    let mut scheduler = Scheduler::new(fleet, "one").unwrap();
    let mut starts = BTreeMap::<_, Vec<Duration>>::new();
    let mut steps = BTreeMap::<String, (u64, usize)>::new();
    let last = 3 + 17 * load;
    let mut now = Duration::ZERO;
    loop {
        now += scheduler.wait(now);
        if now >= BUSY_HOURS {
            return starts;
        }
        let job = scheduled(scheduler.take(now).unwrap().expect("wait must identify runnable work"));
        starts.entry((job.target.clone(), job.schedule.id.clone())).or_default().push(now);
        let (elapsed, cpu_ms, outcome) = match job.schedule.collection {
            ScheduledCollection::QueryHistory { .. } => {
                let (hour, step) = steps.entry(job.target.clone()).or_default();
                (*hour, *step) = (now.as_secs() / 3600, if *hour == now.as_secs() / 3600 { *step + 1 } else { 1 });
                match *step {
                    1 => (2, 200, Outcome::More),
                    2 => (10, 1_900, Outcome::ContinueBatch(NextBatch::TopQueries)),
                    3..=6 => (3, 110, Outcome::ContinueBatch(NextBatch::TopQueries)),
                    7 => (12, 1_300, Outcome::ContinueBatch(NextBatch::Rest)),
                    step if step < last => (5, 160, Outcome::ContinueBatch(NextBatch::Rest)),
                    step if step == last => (15, 1_300, Outcome::Complete),
                    _ => (2, 200, Outcome::Complete),
                }
            }
            ScheduledCollection::Snapshot { .. } if job.target == "0" => (4, 200, Outcome::Complete),
            _ if ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident => {
                (2, poll_cpu_ms, Outcome::Complete)
            }
            _ => (2, 40, Outcome::Complete),
        };
        let observed = culprit_protocol::read_metrics::ReadCost { cpu_ms: Some(cpu_ms), ..Default::default() };
        now += seconds(elapsed);
        scheduler.settle(now, outcome, observed, &LoadCheck::default()).unwrap();
    }
}

fn longest_gap(mut starts: Vec<Duration>) -> Duration {
    starts.extend([Duration::ZERO, BUSY_HOURS]);
    starts.sort_unstable();
    starts.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap()
}

/// From 100 ms on, the polls of a single pool leave no opening. From 500 ms on, those of three pools don't either.
#[test]
fn query_history_and_the_other_reads_each_have_a_turn_every_ten_minutes_behind_polls() {
    let cases = [(1, 1, 40), (1, 3, 40), (1, 1, 100), (1, 1, 500), (3, 1, 40), (3, 3, 40), (3, 1, 500)];
    // Each plays twelve hours of its own, so they need no turns.
    std::thread::scope(|scope| {
        for (pools, load, poll_cpu_ms) in cases {
            scope.spawn(move || everything_has_a_turn(pools, load, poll_cpu_ms));
        }
    });
}

fn everything_has_a_turn(pools: usize, load: usize, poll_cpu_ms: u64) {
    let mut fleet = busy_shard();
    if pools == 1 {
        fleet.targets.iter_mut().for_each(|target| target.admission_group = "west".into());
    }
    let case = format!("{pools} pools, {load} times the load, polls of {poll_cpu_ms} ms");
    let mut turns = BTreeMap::<_, Vec<Duration>>::new();
    for ((id, schedule), times) in busy_hours(&fleet, load, poll_cpu_ms) {
        let kind = match schedule.as_str() {
            "live" | "deadlocks" => {
                let gap = longest_gap(times);
                assert!(gap <= seconds(75), "{case}: {gap:?} without {schedule} of {id}");
                continue;
            }
            "history" => "query history",
            _ => "another read",
        };
        // Nobody sees the costliest queries of an hour before its first read. Polls of 500 ms leave a single pool
        // one turn for query history every ten minutes, so the last of its five databases waits most of an hour.
        if schedule == "history" && (pools, poll_cpu_ms) != (1, 500) {
            for hour in times.chunk_by(|left, right| left.as_secs() / 3600 == right.as_secs() / 3600) {
                assert!(hour[0].as_secs() % 3600 <= 420, "{case}: {hour:?} of {id}");
            }
        }
        // The polls of three pools have to stay close together, or there is no time for the rest of an hour.
        if schedule == "history" && pools == 3 && poll_cpu_ms == 40 {
            for hour in times.chunk_by(|left, right| left.as_secs() / 3600 == right.as_secs() / 3600) {
                assert!(hour.len() >= if load == 1 { 20 } else { 7 }, "{case}: {hour:?} of {id}");
                assert!(hour[6].as_secs() % 3600 <= 1_000, "{case}: {hour:?} of {id}");
            }
        }
        let target = fleet.targets.iter().find(|target| target.id == id).unwrap();
        turns.entry((target.admission_group.clone(), kind)).or_default().extend(times);
    }
    assert_eq!(turns.len(), 2 * pools, "{case}: a pool never read {turns:?}");
    for ((pool, kind), times) in turns {
        let gap = longest_gap(times);
        // Such a read waits until each poll that is due has had its turn since the last one.
        assert!(gap <= seconds(690), "{case}: {gap:?} without {kind} in {pool}");
    }
}
