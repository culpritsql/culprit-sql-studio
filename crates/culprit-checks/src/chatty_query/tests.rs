use culprit_check_kit::test_support::{
    ScanFixture, findings,
    profile::{PROFILE, base_grammar},
};
use culprit_model::{
    dialect::CounterReturn,
    finding::Finding,
    profile::ReportingProfile,
    waits::{WaitClass, WaitStat},
};

use super::*;
use crate::tests::over_a_day_of_scans;

/// Names the values of a grouped write and returns what a counter's update set.
static BATCHES: Profile = Profile {
    grammar: &GrammarProfile {
        counter_return: Some(CounterReturn::Projection {
            clause: "returning",
            updated_row: None,
            add_assignment: false,
        }),
        ..base_grammar()
    },
    reporting: &ReportingProfile {
        many_keys_phrase: |verb| format!("{verb} by a list of keys"),
        sequence_allocation_advice: |_| SequenceAllocationAdvice::BatchInserts(t!("check.log_volume.fix.batch_pages")),
        ..*PROFILE.reporting
    },
    ..PROFILE
};

const READ: &str = "SELECT total FROM app.orders WHERE id = 7";
const UPDATE: &str = "UPDATE app.orders SET state = 1 WHERE id = 7";
const ADDS_ONE: &str = "UPDATE app.numbers SET last = last + 1 WHERE id = 7 RETURNING last";

/// `text` run 60,000 times a day, handling `rows` a run.
fn sent(text: &str, rows: f64) -> ScanFixture {
    ScanFixture::of(&BATCHES).query("item", text, |query| {
        query.executions = 600_000.0;
        query.total_time_ms = 600_000.0;
        query.rows = Some(rows * 600_000.0);
    })
}

fn reported(scan: ScanFixture) -> Vec<Finding> {
    let scan = scan.admit();
    findings(&scan, &ChattyDiagnosis::bind(scan.origin(), scan.plans(), IntervalHistoryPolicy::NONE))
}

fn only(scan: ScanFixture) -> Finding {
    let Ok([finding]) = <[_; 1]>::try_from(reported(scan)) else { panic!("one statement") };
    finding
}

fn labels(finding: &Finding) -> Vec<&str> {
    finding.metrics.iter().map(|metric| metric.label.as_str()).collect()
}

#[test]
fn only_a_small_fast_statement_is_a_round_trip() {
    let found = |rows: f64, mean_ms: f64| {
        let scan = sent(READ, rows).workload(|workload| {
            let query = &mut workload.queries[0];
            query.mean_time_ms = mean_ms;
            query.total_time_ms = mean_ms * query.executions;
            workload.total_time_ms = query.total_time_ms;
        });
        !reported(scan).is_empty()
    };
    assert!(found(2.0, 4.9));
    assert!(!found(2.1, 4.9));
    assert!(!found(2.0, 5.0));
    let unread = sent(READ, 1.0).workload(|workload| workload.queries[0].rows = None);
    assert!(reported(unread).is_empty(), "how many rows it handles wasn't read");
}

#[test]
fn an_empty_answer_is_told_from_a_lookup_and_a_write() {
    let read = |rows: f64| only(sent(READ, rows));
    let nothing = read(0.49);
    assert!(nothing.title.ends_with("most runs find nothing"), "{}", nothing.title);
    assert!(nothing.summary.contains("on average a run returns 0.5 rows."), "{}", nothing.summary);
    let one = read(0.5);
    assert!(one.title.ends_with("one key at a time"), "{}", one.title);
    assert!(one.summary.contains("each run returns about 0.5 row."), "{}", one.summary);
    assert!(read(1.0).summary.contains("returns about 1 row."));
    assert!(read(1.6).summary.contains("returns about 1.6 rows."));
    assert!(only(sent(UPDATE, 0.0)).summary.contains("on average a run changes 0 rows."));
}

#[test]
fn a_repeated_write_says_what_it_changes_and_how_to_group_it() {
    for (text, fix) in [
        (UPDATE, "UPDATE by a list of keys"),
        ("DELETE FROM app.orders WHERE id = 7", "DELETE by a list of keys"),
        ("INSERT INTO app.orders (id) VALUES (7)", "write many rows per statement"),
    ] {
        let one = only(sent(text, 1.0));
        assert!(one.title.ends_with("one row each time"), "{}", one.title);
        assert!(one.summary.contains("each run changes about 1 row."), "{}", one.summary);
        assert!(one.fix.as_ref().unwrap().summary.contains(fix), "{:?}", one.fix);
        let fewer = only(sent(text, 0.9));
        assert!(fewer.title.ends_with("about 0.9 row each time"), "{}", fewer.title);
        assert!(fewer.summary.contains("about 0.9 row."), "{}", fewer.summary);
        let more = only(sent(text, 1.6));
        assert!(more.title.ends_with("about 1.6 rows each time"), "{}", more.title);
        assert!(more.summary.contains("about 1.6 rows."), "{}", more.summary);
    }
}

#[test]
fn a_counter_is_offered_a_batch_only_when_its_update_does_nothing_else() {
    let counter = only(sent(ADDS_ONE, 1.0));
    assert!(counter.summary.contains("adds to last in one row of numbers"), "{}", counter.summary);
    assert_eq!(counter.fix.unwrap().summary, t!("check.log_volume.fix.batch_pages"));
    let busier = only(sent("UPDATE app.numbers SET last = last + 1, seen = 1 WHERE id = 7 RETURNING last", 1.0));
    assert!(busier.fix.unwrap().summary.contains("does not establish an isolated counter-only operation"));
    // The value it returns wasn't added to.
    let replaced = only(sent("UPDATE app.numbers SET last = 5 WHERE id = 7 RETURNING last", 1.0));
    assert!(replaced.fix.unwrap().summary.contains("UPDATE by a list of keys"));
}

#[test]
fn a_counter_says_how_long_it_waited_for_its_row() {
    let waited = |change: fn(&mut culprit_model::workload::QueryStat)| {
        only(sent(ADDS_ONE, 1.0).workload(move |workload| change(&mut workload.queries[0]))).summary
    };
    let unmeasured = waited(|_| ());
    assert!(!unmeasured.contains("lock waits"), "{unmeasured}");
    let measured = waited(|query| {
        query.waits = vec![WaitStat {
            mechanism: None,
            category: Some(WaitClass::Lock),
            wait_type: None,
            wait_ms: Some(60_000.0),
            tasks: None,
        }];
    });
    assert!(measured.contains("1 min of lock waits"), "{measured}");
}

#[test]
fn a_statement_that_stopped_or_ran_in_a_burst_is_told_in_the_past() {
    let at = |first: &'static str, last: &'static str| {
        let scan = sent(READ, 1.0).workload(move |workload| {
            workload.queries[0].first_seen = Some(first.into());
            workload.queries[0].last_seen = Some(last.into());
        });
        only(scan)
    };
    let running = at(ScanFixture::WINDOW_START, ScanFixture::TAKEN_AT);
    assert!(running.title.contains(" runs "), "{}", running.title);
    assert!(labels(&running).contains(&"Runs per day"), "{:?}", labels(&running));
    let stopped = at(ScanFixture::WINDOW_START, "2026-10-08T12:00:00Z");
    assert!(stopped.title.contains(" ran "), "{}", stopped.title);
    let burst = at("2026-10-11T11:00:00Z", ScanFixture::TAKEN_AT);
    assert!(burst.title.contains(" ran "), "{}", burst.title);
    let named = labels(&burst);
    assert!(named.contains(&"Runs") && !named.iter().any(|label| label.starts_with("Runs per day")), "{named:?}");
}

#[test]
fn a_share_of_a_slow_log_is_of_the_runs_it_logged() {
    let of_logged = |kind| {
        let finding = only(sent(READ, 1.0).workload(|workload| workload.kind = Some(kind)));
        format!("{} {}", finding.summary, finding.impact.label).contains("logged-run time")
    };
    assert_eq!((of_logged(WorkloadKind::SlowLog), of_logged(WorkloadKind::StatementStats)), (true, false));
}

/// The rows a run handles are kept only in the totals, which reach further back than the scans.
#[test]
fn what_the_scans_measured_is_named_beside_the_totals_where_they_differ() {
    let scanned = |runs: f64, mean_ms: f64, others: f64| {
        only(over_a_day_of_scans(sent(READ, 1.0), runs, mean_ms, others).workload(move |workload| {
            // A tenth of the runs came in the last day, or all the more of them.
            workload.timeline.as_mut().unwrap().executions = vec![Some(runs * 2.0)];
        }))
    };
    let like_before = scanned(60_000.0, 1.0, 0.0);
    let named = labels(&like_before);
    assert_eq!(
        named,
        [
            "Runs per day over Culprit's scans",
            "Share of executions over Culprit's scans",
            "Share of executions over the 10 days since statistics were reset",
            "Average duration over Culprit's scans",
        ],
    );
    assert!(like_before.summary.contains("returns about 1 row (counted over"), "{}", like_before.summary);
    let busier = scanned(200_000.0, 3.0, 0.0);
    let named = labels(&busier);
    assert_eq!(named.len(), 6, "{named:?}");
    assert!(named[1].starts_with("Runs per day over") && named[5].starts_with("Average duration over"), "{named:?}");
    // Most of its runs came during the scans: the totals say nothing else.
    let recent = scanned(300_000.0, 3.0, 0.0);
    assert_eq!(labels(&recent).len(), 3, "{:?}", labels(&recent));
}

/// The workload comes by database time, and these cost their round trips.
#[test]
fn the_report_lists_the_four_with_the_highest_score() {
    let runs = [("a", 150_000.0), ("b", 300_000.0), ("c", 200_000.0), ("d", 500_000.0), ("e", 400_000.0)];
    let scan = runs.into_iter().fold(ScanFixture::of(&BATCHES), |scan, (id, runs)| {
        scan.query(id, READ, |query| {
            query.executions = runs * 10.0;
            query.total_time_ms = 600_000.0;
            query.rows = Some(runs * 10.0);
        })
    });
    let listed = reported(scan);
    assert_eq!(listed.iter().map(|finding| finding.subject.name.as_str()).collect::<Vec<_>>(), ["d", "e", "b", "c"]);
    assert!(listed.is_sorted_by(|a, b| a.impact.score > b.impact.score));
}
