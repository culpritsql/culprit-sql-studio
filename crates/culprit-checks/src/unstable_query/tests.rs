use culprit_check_kit::{
    Check,
    lock_advice::LockHolder,
    test_support::{ScanFixture, plan_of, profile::PROFILE, step},
};
use culprit_model::{
    ReferencedKeyLockKind, StorageWaitComparison, UnstableQueryGuidance, WaitClass,
    finding::Finding,
    key,
    plan::{NodeKind, PortablePlan},
    profile::ReportingProfile,
    waits::{QueryWaitCoverage, WaitStat},
    workload::PlanVariant,
};

use super::*;
use crate::tests::{over_a_day_of_scans, queries::plan};

const FAST_RUNS: f64 = 100_000.0;
const SLOW_MS: f64 = 2_000.0;

/// An engine that can log slow statements, explains its averages, and locks a referenced row for its key only.
static LOGS_SLOW_WAITS: Profile = Profile {
    reporting: &ReportingProfile {
        explain_aggregate_run_variation: true,
        unstable_query_guidance: UnstableQueryGuidance {
            can_log_slow_waits: true,
            referenced_lock: ReferencedKeyLockKind::KeyShare,
            storage_comparison: StorageWaitComparison::None,
            ..PROFILE.reporting.unstable_query_guidance
        },
        ..*PROFILE.reporting
    },
    ..PROFILE
};

/// 100,000 runs of a millisecond, of which `slow` took two seconds.
fn swing(query: &mut QueryStat, slow: f64) {
    query.executions = FAST_RUNS;
    query.total_time_ms = (FAST_RUNS - slow) + slow * SLOW_MS;
    query.mean_time_ms = query.total_time_ms / FAST_RUNS;
    query.max_time_ms = Some(SLOW_MS);
    let mean = query.mean_time_ms;
    let squares = (FAST_RUNS - slow) * (1.0 - mean).powi(2) + slow * (SLOW_MS - mean).powi(2);
    query.stddev_time_ms = Some((squares / FAST_RUNS).sqrt());
}

fn swings(scan: ScanFixture, slow: f64) -> ScanFixture {
    scan.query("report", "SELECT total FROM app.orders WHERE id = 7", |query| swing(query, slow))
}

fn changed(slow: f64, change: impl FnOnce(&mut QueryStat)) -> ScanFixture {
    swings(ScanFixture::healthy(), slow).workload(|workload| change(&mut workload.queries[0]))
}

/// Runs the check once: without the runs between scans the totals decide, and these scans lie between the two answers.
fn reported_with(scan: ScanFixture, history: IntervalHistoryPolicy) -> Vec<Finding> {
    let scan = scan.admit();
    let queries = &scan.base().fields().workload.as_ref().unwrap().queries;
    let owners = queries
        .iter()
        .enumerate()
        .filter_map(|(position, query)| Some((position, query.plan.as_ref()?.engine.clone())))
        .collect();
    let holder: CaptureWords =
        |_, _, bar, _| LockHolder { lead: format!("Log runs over {:?}.", bar.unwrap()), sql: None };
    UnstableDiagnosis::bind(scan.contributed(owners), holder, None, history).run(&scan.scan()).unwrap().listed
}

fn reported(scan: ScanFixture) -> Vec<Finding> {
    reported_with(scan, IntervalHistoryPolicy::NONE)
}

fn only(scan: ScanFixture) -> Finding {
    let Ok([finding]) = <[_; 1]>::try_from(reported(scan)) else { panic!("one statement swings") };
    finding
}

fn fix(finding: &Finding) -> &str {
    &finding.fix.as_ref().unwrap().summary
}

/// `runs` runs that average `mean`, spread by `stddev`, up to `max`.
fn statement(runs: f64, mean: f64, stddev: f64, max: f64) -> QueryStat {
    let scan = ScanFixture::healthy()
        .query("report", "SELECT 1", |query| {
            query.executions = runs;
            query.mean_time_ms = mean;
            query.total_time_ms = runs * mean;
            query.stddev_time_ms = Some(stddev);
            query.max_time_ms = Some(max);
        })
        .admit();
    scan.base().fields().workload.as_ref().unwrap().queries[0].clone()
}

/// The extra time of the slow ones among them.
fn excess(runs: f64, mean: f64, stddev: f64, max: f64) -> Option<f64> {
    unstable_excess_ms(&statement(runs, mean, stddev, max))
}

#[test]
fn a_wide_spread_is_three_averages_and_a_slowest_run_of_fifty() {
    assert!(excess(100_000.0, 20.0, 200.0, 2_000.0).is_some());
    assert!(excess(100_000.0, 20.0, 61.0, 1_000.0).is_some());
    assert_eq!(excess(100_000.0, 20.0, 59.0, 1_000.0), None);
    assert!(excess(100_000.0, 21.0, 200.0, 1_050.0).is_some());
    assert_eq!(excess(100_000.0, 21.0, 200.0, 1_049.0), None);
    // Under a second, nobody waits for the slowest run.
    assert!(excess(100_000.0, 1.0, 20.0, 1_000.0).is_some());
    assert_eq!(excess(100_000.0, 1.0, 20.0, 999.0), None);
    // So few runs can't average a fiftieth of the slowest one.
    assert_eq!([0.0, 1.0, 9.0, 49.0].map(|runs| excess(runs, 20.0, 200.0, 1_000.0)), [None; 4]);
}

/// The slowest run took all the time the average leaves for a thousand runs, yet the total has five times as much.
#[test]
fn a_row_that_contradicts_itself_shows_no_slow_runs() {
    let mut row = statement(1_000.0, 2.0, 1_000.0, 2_000.0);
    row.total_time_ms = 10_000.0;
    assert_eq!(unstable_excess_ms(&row), None);
}

/// One lock wait during a migration widens the spread of a statement that is fast otherwise.
#[test]
fn a_few_slow_runs_do_not_make_a_statement_unstable() {
    assert_eq!(excess(1_000.0, 20.0, 60.0, 1_000.0), None, "without the slowest run its spread is no longer wide");
    assert_eq!(excess(200.0, 20.0, 100.0, 2_000.0), None, "one run explains more than all of the spread");
    let slow_runs = |slow: f64| !reported(changed(slow, |_| ())).is_empty();
    assert!(!slow_runs(3.0));
    assert!(slow_runs(4.0));
}

#[test]
fn a_statement_whose_spread_was_not_measured_is_not_judged() {
    assert!(reported(changed(1_000.0, |query| query.stddev_time_ms = None)).is_empty());
    assert!(reported(changed(1_000.0, |query| query.max_time_ms = None)).is_empty());
    assert_eq!(reported(changed(1_000.0, |_| ())).len(), 1);
}

#[test]
fn the_slow_runs_have_to_cost_the_database_something() {
    let told = |slow: f64, share: f64| {
        let time = (FAST_RUNS - slow) + slow * SLOW_MS;
        !reported(changed(slow, |_| ()).other_work(time / share - time)).is_empty()
    };
    // Nearly all of its time is in slow runs: a hundredth of the database's time counts.
    assert!(told(1_000.0, 0.0101));
    assert!(!told(1_000.0, 0.0099));
    // Twenty slow runs are a quarter of its time: half a hundredth takes two.
    assert!(!told(20.0, 0.0101));
    assert!(told(20.0, 0.025));
}

#[test]
fn a_statement_with_several_plans_is_left_to_the_plan_comparison() {
    let with = |plans: Vec<PlanVariant>| reported(changed(1_000.0, |query| query.plans = plans));
    let same_plan = |found: &[Finding]| found[0].summary.starts_with("Same query, same plan");
    assert!(!same_plan(&with(vec![])));
    assert!(same_plan(&with(vec![plan("1", FAST_RUNS, 20.0)])));
    assert!(with(vec![plan("1", 50_000.0, 20.0), plan("2", 50_000.0, 20.0)]).is_empty());
}

#[test]
fn a_statement_that_stopped_is_told_in_the_past() {
    let title = |last: &str| only(changed(1_000.0, |query| query.last_seen = Some(last.into()))).title;
    assert!(title(ScanFixture::TAKEN_AT).contains(" averages "), "{}", title(ScanFixture::TAKEN_AT));
    assert!(title("2026-10-08T12:00:00Z").contains(" averaged "), "{}", title("2026-10-08T12:00:00Z"));
}

fn lock(class: WaitClass, native: Option<&str>, ms: f64) -> WaitStat {
    WaitStat {
        mechanism: None,
        category: Some(class),
        wait_type: native.map(Into::into),
        wait_ms: Some(ms),
        tasks: None,
    }
}

/// What the summary says of its waits, when the source kept every class.
fn measured(waits: Vec<WaitStat>) -> Finding {
    only(changed(1_000.0, |query| {
        query.waits = waits;
        query.waits_coverage = Some(QueryWaitCoverage { classes: WaitClass::ALL.to_vec(), complete: true });
    }))
}

fn contains(finding: &Finding, words: &str) {
    assert!(finding.summary.contains(words), "{}", finding.summary);
}

/// About 2,000 seconds of extra time are in the slow runs.
#[test]
fn half_the_extra_time_in_locks_names_the_locks_first() {
    let locks = |seconds: f64| measured(vec![lock(WaitClass::Lock, None, seconds * 1_000.0)]);
    contains(&locks(1_010.0), "do not identify which calls waited or exclude parameter-sensitive plans");
    contains(&locks(900.0), "of lock waits, against at least");
    assert!(!locks(900.0).summary.contains("exclude parameter-sensitive plans"));
    contains(&locks(0.0), "recorded no lock waits in this observation");
    contains(&measured(vec![]), "recorded no lock waits in this observation");
}

#[test]
fn locks_that_were_recorded_are_watched_first() {
    let watched = |finding: Finding| fix(&finding).starts_with("Find what the slow runs wait for");
    assert!(watched(measured(vec![lock(WaitClass::Lock, None, 1.0)])));
    assert!(!watched(measured(vec![lock(WaitClass::Lock, None, 0.0)])));
    assert!(!watched(measured(vec![])));
}

#[test]
fn an_incomplete_record_of_waits_says_so() {
    let partial = |waits: Vec<WaitStat>| only(changed(1_000.0, |query| query.waits = waits));
    contains(&partial(vec![]), "Wait coverage is incomplete");
    contains(&partial(vec![lock(WaitClass::Network, None, 5.0)]), "Wait coverage is incomplete");
    let observed = partial(vec![lock(WaitClass::Lock, None, 5.0)]);
    contains(&observed, "of lock waits were recorded by");
    assert!(fix(&observed).starts_with("Find what the slow runs wait for"));
}

#[test]
fn the_largest_other_wait_is_named_when_it_can_be_explained() {
    let other = |waits: &[(WaitClass, f64)]| {
        measured(waits.iter().map(|(class, ms)| lock(*class, Some(&format!("{class:?}-wait")), *ms)).collect())
    };
    contains(&other(&[(WaitClass::Network, 500.0)]), "it also recorded Network-wait (500 ms): the application reading");
    contains(&other(&[(WaitClass::Io, 500.0), (WaitClass::Network, 400.0)]), "Io-wait (500 ms): reading pages");
    contains(
        &other(&[(WaitClass::Memory, 500.0), (WaitClass::Lock, 10.0)]),
        "Memory-wait (500 ms): waiting for a memory",
    );
    // CPU isn't waiting, and a larger wait nobody can explain hides none of the smaller ones.
    contains(&other(&[(WaitClass::Network, 400.0), (WaitClass::Cpu, 900.0)]), "Network-wait");
    for unexplained in [
        other(&[(WaitClass::Network, 400.0), (WaitClass::Latch, 500.0)]),
        other(&[(WaitClass::Network, 0.0)]),
        other(&[(WaitClass::Lock, 400.0)]),
    ] {
        assert!(!unexplained.summary.contains("it also recorded"), "{}", unexplained.summary);
    }
    let mut unknown = lock(WaitClass::Io, Some("mystery"), 1.0);
    unknown.category = None;
    let unclassified = measured(vec![lock(WaitClass::Network, Some("Network-wait"), 400.0), unknown]);
    assert!(!unclassified.summary.contains("Network-wait"), "{}", unclassified.summary);
    // The longest native wait gives the class its name, and the class itself where none is known.
    let two = measured(vec![lock(WaitClass::Io, Some("short"), 1.0), lock(WaitClass::Io, Some("long"), 2.0)]);
    contains(&two, "it also recorded long (3 ms)");
    assert!(!measured(vec![lock(WaitClass::Io, None, 2.0)]).summary.contains("long"));
}

#[test]
fn what_was_measured_decides_how_new_runs_are_compared() {
    let verify = |kind: Option<WorkloadKind>| {
        let scan = swings(ScanFixture::healthy(), 1_000.0).workload(|workload| workload.kind = kind);
        only(scan).verify.remove(0)
    };
    let expect = |kind, words: &str| assert!(verify(kind).starts_with(words), "{}", verify(kind));
    expect(Some(WorkloadKind::PlanCache), "On a test copy");
    expect(Some(WorkloadKind::SlowLog), "Collect equal-length query-log samples");
    expect(Some(WorkloadKind::QueryLog), "Collect equal-length query-log samples");
    expect(None, "Capture slow runs in the ");
    let history = IntervalHistoryPolicy {
        interval_source: |kind| {
            (kind == Some(WorkloadKind::IntervalHistory)).then_some(key!("check.unstable_query.fix.watch"))
        },
        unstable_verify_key: Some(key!("check.unstable_query.verify.query_store")),
        ..IntervalHistoryPolicy::NONE
    };
    let kept = |kind| {
        let scan = swings(ScanFixture::healthy(), 1_000.0).workload(|workload| workload.kind = Some(kind));
        reported_with(scan, history)[0].verify[0].starts_with("Compare equal Query Store windows")
    };
    assert!(kept(WorkloadKind::IntervalHistory));
    assert!(!kept(WorkloadKind::PlanCache));
}

#[test]
fn a_slow_log_only_knows_the_runs_it_kept() {
    let impact = |kind| {
        let scan = swings(ScanFixture::healthy(), 1_000.0).workload(|workload| workload.kind = kind);
        only(scan).impact.label
    };
    assert!(impact(Some(WorkloadKind::SlowLog)).contains("of logged-run time"));
    assert!(impact(None).contains("of database time"));
}

/// A source of totals never says when its slow runs were. The scans do, so without them nobody is alarmed.
#[test]
fn totals_alone_never_grade_above_low() {
    // A quarter of all runs came in a day of scans: eight minutes of slow runs.
    let measured = || over_a_day_of_scans(changed(1_000.0, |_| ()), FAST_RUNS / 4.0, 21.0, 1.0);
    let severity = |scan: ScanFixture| only(scan).severity;
    assert_eq!(severity(measured()), Severity::Medium);
    let without = |lose: fn(&mut Workload)| severity(measured().workload(lose));
    assert_eq!(without(|workload| workload.timeline = None), Severity::Low);
    assert_eq!(without(|workload| workload.queries[0].trend = None), Severity::Low);
    assert_eq!(without(|workload| workload.timeline.as_mut().unwrap().executions[0] = None), Severity::Low);
    // The scans saw it cost little, whatever its totals add up to.
    assert_eq!(severity(over_a_day_of_scans(changed(1_000.0, |_| ()), 100.0, 21.0, 1.0)), Severity::Low);
    // A source of the last days dates its slow runs itself.
    assert_eq!(severity(changed(1_000.0, |_| ())), Severity::Medium);
}

#[test]
fn the_average_is_the_one_culprits_scans_measured() {
    let labels = |runs: f64, mean: f64| {
        let finding = only(over_a_day_of_scans(changed(1_000.0, |_| ()), runs, mean, 1.0));
        (finding.metrics.iter().map(|metric| metric.label.clone()).collect::<Vec<_>>(), finding.summary)
    };
    // Its totals average 21 ms. Twice that in the scans is worth both averages.
    let (both, summary) = labels(100.0, 100.0);
    assert_eq!(both[0], "Average over Culprit's scans");
    assert!(both[1].starts_with("Average over ") && both[1] != both[0], "{both:?}");
    assert!(both.iter().any(|label| label.starts_with("Slow runs' extra time over ")), "{both:?}");
    assert!(summary.contains("than its average of "), "{summary}");
    let (one, summary) = labels(100.0, 21.0);
    assert_eq!(one[0], "Average over Culprit's scans");
    assert_eq!(one[1], "Slowest");
    assert!(summary.contains("more than the average, together over "), "{summary}");
    // Half of all its runs came in the scans, so they are its history.
    let (recent, summary) = labels(FAST_RUNS / 2.0, 21.0);
    assert!(recent.contains(&"Slow runs' extra time (at least)".to_owned()), "{recent:?}");
    assert!(summary.contains("more than the average, together."), "{summary}");
}

const INSERTS: &str = "INSERT INTO app.orders (id, customer_id) VALUES (1, 2)";

fn writes() -> PortablePlan {
    plan_of(PROFILE.id.clone(), step(NodeKind::Modify, 1.0), "app", "orders")
}

/// `text` writes the values it is given to a table with a primary key and a foreign key.
fn inserts(profile: &'static Profile, text: &str, slow: f64) -> ScanFixture {
    ScanFixture::of(profile)
        .table("customers", |_| {})
        .table("orders", |_| {})
        .index("orders", "pk_orders", &["id"], |index| {
            index.is_primary_key = true;
            index.is_unique = true;
        })
        .query("insert", text, |query| {
            swing(query, slow);
            query.plan = Some(writes());
        })
}

fn refers(scan: ScanFixture, column: &str, parent: &str) -> ScanFixture {
    scan.foreign_key("orders", column, parent, |_| {})
}

#[test]
fn an_insert_of_values_can_wait_for_its_keys_and_the_rows_it_refers_to() {
    let alone = only(inserts(&PROFILE, INSERTS, 1_000.0));
    contains(&alone, "looks its key up in pk_orders to see whether a row already has it: one lookup");
    contains(&alone, "for another transaction inserting the same key");
    assert!(!alone.summary.contains("foreign key"), "{}", alone.summary);
    assert!(
        fix(&alone)
            .contains("Another transaction inserting the same key holds this one until it commits or rolls back:")
    );

    let one = only(refers(inserts(&PROFILE, INSERTS, 1_000.0), "customer_id", "customers"));
    contains(&one, "its foreign key on customer_id checks each row it inserts against customers");
    contains(&one, "for a transaction that locks, updates or deletes the referenced row of customers");
    assert!(!one.summary.contains("FOR KEY SHARE"), "{}", one.summary);
    assert!(fix(&one).contains("and so does one that locks, updates or deletes"), "{}", fix(&one));

    let two = refers(
        refers(inserts(&LOGS_SLOW_WAITS, INSERTS, 1_000.0), "customer_id", "customers"),
        "payer_id",
        "CUSTOMERS",
    );
    let two = only(two);
    contains(&two, "its foreign keys on customer_id and payer_id check each row it inserts against customers:");
    contains(&two, "(FOR KEY SHARE)");
    contains(&two, "deletes or changes the key of the referenced row of customers");
}

#[test]
fn an_insert_whose_key_the_database_assigns_repeats_none() {
    let finding = only(inserts(&PROFILE, "INSERT INTO app.orders (customer_id) VALUES (2)", 1_000.0));
    contains(&finding, "Its plan reads no table (it writes the values it is given), the captured plan");
    assert!(!finding.summary.contains("inserting the same key"), "{}", finding.summary);
    assert!(fix(&finding).contains("A transaction that locks the table"), "{}", fix(&finding));
}

#[test]
fn an_update_and_a_plan_that_reads_have_no_rows_to_check() {
    let update =
        refers(inserts(&PROFILE, "UPDATE app.orders SET total = 1 WHERE id = 7", 1_000.0), "customer_id", "customers");
    assert!(!only(update).summary.contains("foreign key"));
    let reads = |node: NodeKind| {
        let scan = inserts(&PROFILE, INSERTS, 1_000.0).workload(|workload| {
            workload.queries[0].plan = Some(plan_of(PROFILE.id.clone(), step(node, 1.0), "app", "orders"));
        });
        only(scan).summary.contains("Wait coverage is incomplete")
    };
    assert!(reads(NodeKind::Seek) && reads(NodeKind::Scan));
    assert!(!reads(NodeKind::Modify));
}

#[test]
fn a_skipped_row_inserted_nothing() {
    let nothing = |text: &str, rows: Option<f64>| {
        let scan = inserts(&PROFILE, text, 1_000.0)
            .workload(|workload| workload.queries[0].rows_affected = rows.map(|rows| rows * FAST_RUNS));
        only(scan).summary.contains("found their key already there and inserted nothing")
    };
    const SKIPS: &str = "INSERT INTO app.orders (id, customer_id) VALUES (1, 2) ON CONFLICT DO NOTHING";
    assert!(nothing(SKIPS, Some(0.49)));
    assert!(!nothing(SKIPS, Some(0.5)));
    assert!(!nothing(SKIPS, None));
    assert!(!nothing(INSERTS, Some(0.1)), "a conflict would have been an error");
    let two = "INSERT INTO app.orders (id, customer_id) VALUES (1, 2), (3, 4) ON CONFLICT DO NOTHING";
    assert!(!nothing(two, Some(0.1)), "one of two rows");
}

/// About 2,000 seconds of extra time are in the slow runs.
#[test]
fn a_little_recorded_io_is_context_and_much_of_it_is_no_excuse() {
    let io = |seconds: Option<f64>| {
        let scan = inserts(&PROFILE, INSERTS, 1_000.0).workload(|workload| {
            workload.queries[0].waits =
                seconds.map(|seconds| lock(WaitClass::Io, None, seconds * 1_000.0)).into_iter().collect();
        });
        let finding = only(scan);
        let said = finding.summary.contains("Its recorded data-file I/O took");
        assert_eq!(said, finding.metrics.iter().any(|metric| metric.is("check.unstable_query.metric.io")));
        assert_eq!(said, !fix(&finding).contains("Compare log and storage timing"), "{}", fix(&finding));
        said
    };
    assert!(io(Some(100.0)));
    assert!(!io(Some(250.0)));
    assert!(!io(None));
}

#[test]
fn slow_runs_under_one_an_hour_are_logged_instead_of_watched() {
    let fix_of = |profile, slow: f64| fix(&only(inserts(profile, INSERTS, slow))).to_owned();
    // The window is 240 hours.
    assert!(fix_of(&LOGS_SLOW_WAITS, 239.0).starts_with("The extra time can come from as few as 239 slow runs"));
    assert!(fix_of(&LOGS_SLOW_WAITS, 242.0).starts_with("Find what the slow runs wait for"));
    assert!(fix_of(&PROFILE, 200.0).starts_with("Find what the slow runs wait for"), "nothing to log them with");
    // Twenty averages, on the next common threshold.
    assert!(fix_of(&LOGS_SLOW_WAITS, 200.0).contains("Log runs over 100.0."));
    assert!(fix_of(&LOGS_SLOW_WAITS, 201.0).contains("Log runs over 200.0."));
    let undated = inserts(&LOGS_SLOW_WAITS, INSERTS, 200.0).workload(|workload| {
        workload.window_hours = None;
        workload.window_start = None;
    });
    assert!(reported(undated).iter().all(|finding| fix(finding).starts_with("Find what the slow runs wait for")));
}

#[test]
fn an_insert_that_stopped_names_what_may_have_replaced_it() {
    let stopped = |successor: Option<&str>| {
        let mut scan = inserts(&PROFILE, INSERTS, 1_000.0)
            .workload(|workload| workload.queries[0].last_seen = Some("2026-10-08T12:00:00Z".into()));
        if let Some(text) = successor {
            scan = scan.query("newer", text, |query| {
                query.plan = Some(writes());
                query.first_seen = Some("2026-10-08T12:00:00Z".into());
                query.last_seen = Some(ScanFixture::TAKEN_AT.into());
                query.max_time_ms = Some(40.0);
            });
        }
        fix(&only(scan)).to_owned()
    };
    let gone = stopped(None);
    assert!(gone.starts_with("This statement no longer runs. These historical outliers"), "{gone}");
    let replaced = stopped(Some("INSERT INTO app.orders (id, customer_id, note) VALUES (1, 2, 'x')"));
    assert!(replaced.contains("Query newer, ") && replaced.contains("slowest recorded run took 40 ms"), "{replaced}");
}

#[test]
fn an_aggregate_says_since_when_it_counts() {
    let caveats = |change: fn(&mut QueryStat)| {
        let scan =
            swings(ScanFixture::of(&LOGS_SLOW_WAITS), 1_000.0).workload(|workload| change(&mut workload.queries[0]));
        only(scan).caveats.join(" ")
    };
    let since = caveats(|query| query.first_seen = Some("2026-10-02T12:00:00Z".into()));
    assert!(since.contains("per statement since Oct 2"), "{since}");
    assert!(caveats(|_| ()).contains("per statement in "), "{}", caveats(|_| ()));
}
