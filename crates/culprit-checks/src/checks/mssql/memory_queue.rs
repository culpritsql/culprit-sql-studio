//! The `memory-queue` check: Waiting for memory takes a real amount of time (a minute an hour or more), or queries in this database were queueing for a memory grant when the scan ran.

use std::sync::LazyLock;

use super::kit;
use crate::checks::pressure::*;
use crate::evidence::Requirement as Evidence;
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};
mod recorded;

const ID: &str = "memory-queue";
pub(crate) static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declaration(
        ID,
        Category::Configuration,
        &[],
        &[Requirement::Observed(|scan| {
            scan.base()
                .fields()
                .pressure
                .as_ref()
                .and_then(|pressure| pressure.signal(culprit_core::signal_id::MEMORY_GRANTS_PENDING))
                .is_some()
        })],
    );
    declaration.graded_signal = Some(culprit_check_kit::GradedSignal {
        key: culprit_model::MetricKey::parse(culprit_core::signal_id::MEMORY_GRANTS_PENDING)
            .expect("a valid signal key"),
    });
    declaration
});

kit::native_diagnosis!(
    MemoryQueueCheck, case<'native> = MemoryQueue<'native>, declaration = DECLARATION,
    decide = |input| memory_queues(input.snapshot, input.access).into_iter().map(decision).collect(),
    verdict = verdict, word = words,
);

pub fn memory_queue_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.memory_queue.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.memory_queue.info.description"),
    }
}

check!(
    MemoryQueueCheck: memory_queue_info,
    decide = memory_queues, policy = admitted,
    render = memory_queue_finding,
    case<'s> = MemoryQueue<'s>,
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_core::signal_id::MEMORY_GRANTS_PENDING),
        timed_files: false,
        complete: true
    }],
);

/// The memory-queue findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn memory_queue(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &MemoryQueueCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// Queries waiting for memory: on record over a measured period, from grant waits since the start, or queueing when
/// the scan ran.
pub struct MemoryQueue<'s> {
    database: &'s str,
    workload: Option<&'s culprit_core::Workload>,
    hours: Option<f64>,
    engine_label: &'static str,
    access: EngineAccess,
    basis: QueueBasis<'s>,
}
enum QueueBasis<'s> {
    Aggregate(AggregateQueue),
    Recorded(recorded::RecordedQueue<'s>),
}
struct AggregateQueue {
    /// Memory waits' share of all waiting, and their time an hour.
    share: f64,
    memory_per_hour: f64,
    /// Memory waits are a real part of the waiting on record: 5% of it, a minute an hour or more.
    history: bool,
    /// The waits are Query Store's window for this database, not the server's totals since it started.
    windowed: bool,
    /// The waits are the instance's totals since it started, every database's.
    shared: bool,
    /// Grant waits (RESOURCE_SEMAPHORE) since the start, and an hour.
    grant_ms: f64,
    grants_per_hour: f64,
    /// Grant waits since the start are this database's (on Azure SQL Database), a minute an hour or more.
    grants: bool,
    /// Queries in this database waiting for a grant when the scan ran.
    pending: f64,
    /// Grants explain the waiting (grant waits on record, or queries queueing for one now); otherwise the waits may be
    /// grants or allocations, and the advice is to sample them.
    grant_story: bool,
    /// Seen once, when the scan ran, with nothing on record before it.
    seen_once: bool,
    severity: Severity,
    confidence: Confidence,
}

fn memory_queues(snapshot: &Snapshot, access: EngineAccess) -> Vec<MemoryQueue<'_>> {
    let wrap = |basis| MemoryQueue {
        access,
        database: &snapshot.server.database,
        workload: snapshot.workload.as_ref(),
        hours: pressure(snapshot).and_then(|pressure| pressure.uptime_hours),
        engine_label: crate::signals::engine_name(snapshot, access),
        basis,
    };
    let mut cases: Vec<_> =
        aggregate_queues(snapshot, access).into_iter().map(|case| wrap(QueueBasis::Aggregate(case))).collect();
    if let Some(case) = recorded::decide(snapshot, access) {
        cases.push(wrap(QueueBasis::Recorded(case)));
    }
    cases
}

fn aggregate_queues(snapshot: &Snapshot, access: EngineAccess) -> Vec<AggregateQueue> {
    let total = snapshot.waits.iter().map(|w| w.measured_wait_ms()).sum::<Option<f64>>();
    let memory: f64 = snapshot
        .waits
        .iter()
        .filter(|w| category_key(&w.category) == "memory")
        .filter_map(|w| w.measured_wait_ms())
        .sum();
    let share = total.filter(|total| *total > 0.0).map(|total| memory / total);
    // A share needs an amount behind it: 6% of a few seconds of waiting over hours is nobody queueing.
    let (window, windowed) = waits_window(snapshot, access);
    let memory_per_hour = window.map(|h| memory / h);
    let history = share.is_some_and(|share| share >= 0.05) && memory_per_hour.is_some_and(|m| m >= MINUTE_MS);
    // Memory grants alone (RESOURCE_SEMAPHORE), from the wait totals since the server started. The Memory category
    // also holds allocation waits (CMEMTHREAD, MEMORY_ALLOCATION_EXT), which no grant change helps.
    let grant_ms = signal(snapshot, culprit_core::signal_id::GRANT_WAIT_MS).unwrap_or(0.0);
    let grants_per_hour = counter_hours(snapshot).map(|h| grant_ms / h);
    let instance = !snapshot.server.on(culprit_core::Platform::AzureSqlDatabase);
    let grants = !instance && grants_per_hour.is_some_and(|g| g >= MINUTE_MS);
    let pending = signal(snapshot, culprit_core::signal_id::MEMORY_GRANTS_PENDING).unwrap_or(0.0);
    // Instance-wide grant/allocation totals cannot establish queueing in this database.
    if instance && !windowed && pending <= 0.0 {
        return Vec::new();
    }
    if !history && !grants && pending <= 0.0 {
        return Vec::new();
    }
    let seen_once = !history && !grants;
    // Without Query Store's per-database waits, the totals are the instance's since it started: every database's.
    let shared = instance && !windowed;
    vec![AggregateQueue {
        share: share.unwrap_or_default(),
        memory_per_hour: memory_per_hour.unwrap_or(0.0),
        history,
        windowed,
        shared,
        grant_ms,
        grants_per_hour: grants_per_hour.unwrap_or(0.0),
        grants,
        pending,
        grant_story: grants || pending > 0.0,
        seen_once,
        // A measured window can say High; totals since startup describe the past and say at most Medium; one
        // sighting with nothing on record is Low. The instance's totals, with nothing of this database's queueing,
        // don't say this database is the one waiting: Low.
        severity: if (seen_once && pending < 5.0) || (shared && pending <= 0.0) {
            Severity::Low
        } else if history
            && windowed
            && share.is_some_and(|share| share >= 0.2)
            && memory_per_hour.is_some_and(|m| m >= 10.0 * MINUTE_MS)
        {
            Severity::High
        } else {
            Severity::Medium
        },
        confidence: if seen_once {
            Confidence::Low
        } else if pending > 0.0 || (history && windowed) {
            Confidence::High
        } else {
            Confidence::Medium
        },
    }]
}

fn verdict(case: &MemoryQueue<'_>) -> Verdict {
    match &case.basis {
        QueueBasis::Aggregate(case) => kit::verdict(Category::Configuration, case.severity, case.confidence),
        QueueBasis::Recorded(_) => recorded::verdict(),
    }
}

fn metrics(m: &AggregateQueue) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = Vec::new();
    if m.history {
        metrics.push(kit::metric(culprit_core::key!("check.memory_queue.metric.share"), m.share, Unit::Ratio));
        metrics.push(kit::metric(
            culprit_core::key!("check.memory_queue.metric.per_hour"),
            m.memory_per_hour,
            Unit::Ms,
        ));
    }
    if m.grants {
        metrics.push(kit::metric(culprit_core::key!("check.memory_queue.metric.grants"), m.grant_ms, Unit::Ms));
    }
    if m.pending > 0.0 {
        metrics.push(kit::metric(culprit_core::key!("check.memory_queue.metric.pending"), m.pending, Unit::Count));
    }
    metrics
}

fn decision(case: MemoryQueue<'_>) -> Decision<MemoryQueue<'_>> {
    let data = match &case.basis {
        QueueBasis::Recorded(recorded) => recorded::decision(recorded),
        QueueBasis::Aggregate(aggregate) => {
            let mut decided = kit::decision((), "server", SubjectKind::Database, case.database);
            decided.evidence.impact.score = culprit_check_kit::ScoreBasis::Explicit(
                base_score(aggregate.severity) + if aggregate.history { aggregate.share.min(1.0) * 40.0 } else { 0.0 },
            );
            decided.evidence.metrics = metrics(aggregate);
            decided
        }
    };
    kit::with_case(data, case)
}

fn memory_queue_finding(_: &Snapshot, case: MemoryQueue<'_>) -> Finding {
    let words = words(&case);
    let verdict = verdict(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}

fn words(case: &MemoryQueue<'_>) -> Words {
    match &case.basis {
        QueueBasis::Aggregate(aggregate) => aggregate_words(aggregate, case),
        QueueBasis::Recorded(recorded) => recorded::words(recorded, case.access.grammar()),
    }
}

fn aggregate_words(m: &AggregateQueue, case: &MemoryQueue<'_>) -> Words {
    let mut f = Words { metric_labels: kit::metric_labels(&metrics(m)), ..Default::default() };
    let (share, per_hour) = (format::percent(m.share), format::duration(m.memory_per_hour));
    let pending = format::count(m.pending);
    // The instance's totals (`shared`) are only said with queries queueing now, whose title it is.
    f.title = if m.pending > 0.0 {
        t!("check.memory_queue.title.pending", n = m.pending, count = &pending)
    } else if m.history {
        t!("check.memory_queue.title.history", share = &share, per_hour = &per_hour)
    } else {
        t!(
            "check.memory_queue.title.grants",
            time = format::duration(m.grant_ms),
            since = kit::uptime(case.engine_label, case.hours, false)
        )
    };
    let mut parts = Vec::new();
    if m.history {
        let window = if m.windowed {
            case.workload.map(|w| w.window_phrase()).unwrap_or_default()
        } else {
            t!("check.memory_queue.window.since_started", since = kit::uptime(case.engine_label, case.hours, false))
        };
        parts.push(if m.shared {
            t!("check.memory_queue.summary.history_instance", share = &share, window = window, per_hour = &per_hour)
        } else {
            t!("check.memory_queue.summary.history", share = &share, window = window, per_hour = &per_hour)
        });
    }
    // Grant waits on record are this database's (on Azure SQL Database): an instance's are never said as its.
    if m.grants {
        parts.push(t!(
            "check.memory_queue.summary.grants",
            since = kit::uptime(case.engine_label, case.hours, true),
            time = format::duration(m.grant_ms),
            per_hour = format::duration(m.grants_per_hour)
        ));
    }
    if m.pending > 0.0 {
        parts.push(t!("check.memory_queue.summary.pending", n = m.pending, count = &pending));
    }
    parts.push(if m.grant_story {
        t!("check.memory_queue.summary.grant_story")
    } else {
        t!("check.memory_queue.summary.allocations")
    });
    f.summary = parts.join(" ");
    f.impact_label = if m.history {
        t!("check.memory_queue.impact.share", share = &share)
    } else if m.pending > 0.0 {
        t!("check.memory_queue.impact.pending", count = &pending)
    } else {
        t!("check.memory_queue.impact.grants", time = format::duration(m.grant_ms))
    };
    if m.seen_once {
        f.caveats.push(seen_once());
    }
    f.fix = Some(Fix {
        summary: if m.grant_story {
            t!("check.memory_queue.fix.grants")
        } else {
            t!(
                "check.memory_queue.fix.sample",
                waits = culprit_core::t!("core.dashboard.tile.waits"),
                now = culprit_core::t!("core.dashboard.tile.now")
            )
        },
        sql: None,
        cost: None,
    });
    f.verify = vec![t!(
        "check.memory_queue.verify",
        now = culprit_core::t!("core.dashboard.tile.now"),
        waits = culprit_core::t!("core.dashboard.tile.waits")
    )];
    f
}
