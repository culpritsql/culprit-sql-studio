use super::*;
use culprit_check_kit::test_support::{ScanFixture, findings};
use culprit_model::{finding::Finding, resources::SignalUnit};

fn connections(used: f64, peak: Option<f64>, seconds_ago: Option<f64>) -> Finding {
    let mut scan = ScanFixture::healthy().pressure(|pressure| pressure.uptime_hours = Some(30.0)).signal(
        signal_id::CONNECTIONS,
        used,
        SignalUnit::Percent,
    );
    if let Some(peak) = peak {
        scan = scan.signal(signal_id::MAX_USED_CONNECTIONS, peak, SignalUnit::Percent);
    }
    if let Some(seconds) = seconds_ago {
        scan = scan.signal(signal_id::MAX_USED_CONNECTIONS_AGO, seconds, SignalUnit::Seconds);
    }
    findings(&scan.admit(), &WorkerPressureDiagnosis::bind(None, WorkerPressureWords::default())).remove(0)
}

/// Near the limit now is what counts. A busiest moment is told only when it has passed.
#[test]
fn connections_near_their_limit_now_come_before_the_busiest_moment() {
    let now = t!("check.worker_pressure.title.connections", percent = "85");
    assert_eq!(connections(85.0, Some(100.0), Some(60.0)).title, now);
    let ago = |seconds| {
        t!("check.worker_pressure.title.limit_ago", engine = "Database", ago = format::duration(seconds * 1_000.0))
    };
    assert_eq!(connections(84.0, Some(100.0), Some(60.0)).title, ago(60.0));
    let since = uptime_words(Some(30.0), "Database", false);
    let title = t!("check.worker_pressure.title.limit_since", engine = "Database", since = since);
    assert_eq!(connections(84.0, Some(100.0), None).title, title);

    let busiest = |used, peak| {
        let summary = connections(used, peak, None).summary;
        let lowered = t!("check.worker_pressure.summary.lowered", percent = "120");
        let percent = format!("{used:.0}");
        let at_limit = t!("check.worker_pressure.summary.busiest", engine = "Database", percent = percent);
        (summary.contains(&lowered), summary.contains(&at_limit))
    };
    assert_eq!(busiest(84.0, Some(100.0)), (false, true));
    assert_eq!(busiest(84.0, Some(120.0)), (true, false), "the limit is lower than it was then");
    assert_eq!(busiest(85.0, Some(120.0)), (false, false));
    assert_eq!(busiest(85.0, None), (false, false));
}

fn queue(waiting: f64, total: Option<f64>, history: bool) -> Finding {
    let queue = WorkerQueue {
        waiting,
        total,
        per_hour: Some(1_000.0),
        history,
        severity: Severity::Medium,
        confidence: Confidence::High,
    };
    let scan = ScanFixture::healthy().pressure(|pressure| pressure.uptime_hours = Some(30.0)).admit();
    let check = WorkerPressureDiagnosis::bind(Some(scan.contributed(queue)), WorkerPressureWords::default());
    findings(&scan, &check).remove(0)
}

/// A request that waits now is counted. Without one, only the recorded wait is told.
#[test]
fn a_worker_queue_tells_who_waits_now_and_what_was_recorded() {
    let measured = |finding: &Finding| finding.metrics.iter().map(|metric| metric.key.clone()).collect::<Vec<_>>();
    let seen = culprit_check_kit::worker_queue::seen_once();
    let waiting = queue(1.0, Some(0.0), false);
    assert_eq!(waiting.title, t!("check.worker_pressure.title.waiting", n = 1, count = "1"));
    assert_eq!(measured(&waiting), [WAITING_METRIC]);
    assert!(waiting.summary.contains(&t!("check.worker_pressure.summary.waiting", n = 1, count = "1")));
    assert!(waiting.caveats.contains(&seen));

    let recorded = queue(0.0, Some(5_000.0), true);
    let since = uptime_words(Some(30.0), "Database", false);
    let time = format::duration(5_000.0);
    assert_eq!(recorded.title, t!("check.worker_pressure.title.waited", time = time, since = since));
    assert_eq!(measured(&recorded), [WAITED_METRIC]);
    assert!(!recorded.summary.contains(&t!("check.worker_pressure.summary.waiting", n = 0, count = "0")));
    assert!(!recorded.caveats.contains(&seen));
    assert_eq!(measured(&queue(1.0, Some(5_000.0), true)), [WAITED_METRIC, WAITING_METRIC]);
}
