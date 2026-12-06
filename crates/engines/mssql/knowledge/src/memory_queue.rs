//! Interpret SQL Server's measured memory queue and qualified native grant points independently.

use culprit_check_kit::{
    CheckDecl, Contributed, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::{
    EngineRefusal, Fix, MetricKey, Platform, Result, Severity, Unit,
    finding::{Category, Confidence, SubjectKind},
    format, key,
    resources::signal_id,
    t,
    waits::WaitClass,
    workload::Workload,
};
use std::sync::LazyLock;

use super::pressure_checks as kit;

mod recorded;
pub use recorded::{MAX_DISPLAYED_CONTEXTS, MAX_STATEMENT_CHARACTERS, QueueParticipant, QueuePoint};

const MINUTE_MS: f64 = 60_000.0;

pub fn declaration() -> CheckDecl {
    let mut declaration = kit::declaration(
        culprit_model::CheckId::parse("memory-queue").expect("declared check ID"),
        Category::Configuration,
    );
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base()
            .fields()
            .pressure
            .as_ref()
            .and_then(|pressure| pressure.signal(&MetricKey::from_static(signal_id::MEMORY_GRANTS_PENDING)))
            .is_some()
    })];
    declaration.graded_signal = Some(culprit_check_kit::GradedSignal {
        key: culprit_model::MetricKey::parse(signal_id::MEMORY_GRANTS_PENDING).expect("a valid signal key"),
    });
    declaration
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(declaration);

pub struct MemoryQueueDiagnosis {
    positions: Contributed<Vec<usize>>,
    point: Contributed<Option<QueuePoint>>,
}

impl MemoryQueueDiagnosis {
    pub fn bind(positions: Contributed<Vec<usize>>, point: Contributed<Option<QueuePoint>>) -> Self {
        Self { positions, point }
    }
}

impl Diagnosis for MemoryQueueDiagnosis {
    type Case<'s> = MemoryQueue<'s>;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let positions = scan.contribution(&self.positions)?;
        let point = scan.contribution(&self.point)?;
        let fields = scan.base().fields();
        let workload = fields.workload.as_ref();
        let mut windowed = false;
        for position in positions {
            let query =
                workload.and_then(|workload| workload.queries.get(*position)).ok_or(EngineRefusal::InvalidSource)?;
            windowed |= query.waits.iter().any(|wait| wait.wait_ms.is_some_and(|ms| ms > 0.0));
        }
        let profile = scan.engine().spec();
        let engine_label =
            profile.product(&scan.server().product).map_or_else(|| profile.label(), |product| product.label);
        let wrap = |basis| MemoryQueue {
            database: &scan.server().database,
            workload,
            hours: fields.pressure.as_ref().and_then(|pressure| pressure.uptime_hours),
            engine_label,
            basis,
        };
        let mut cases = aggregate_queues(scan, windowed && profile.rounds_windowed_workload_to_intervals())
            .into_iter()
            .map(|aggregate| wrap(QueueBasis::Aggregate(aggregate)))
            .collect::<Vec<_>>();
        if let Some(recorded) = point.as_ref().and_then(recorded::decide) {
            cases.push(wrap(QueueBasis::Recorded(recorded)));
        }
        Ok(cases.into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }
    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case)
    }
}

culprit_check_kit::diagnose!(MemoryQueueDiagnosis);

/// Queries waiting for memory: on record over a measured period, from grant waits since the start, or queueing when
/// the scan ran.
pub struct MemoryQueue<'s> {
    database: &'s str,
    workload: Option<&'s Workload>,
    hours: Option<f64>,
    engine_label: &'static str,
    basis: QueueBasis,
}
enum QueueBasis {
    Aggregate(AggregateQueue),
    Recorded(recorded::RecordedQueue),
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

fn aggregate_queues(scan: &Scan<'_>, windowed: bool) -> Vec<AggregateQueue> {
    let fields = scan.base().fields();
    let total =
        fields.waits.iter().map(|wait| wait.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0)).sum::<Option<f64>>();
    let memory: f64 = fields
        .waits
        .iter()
        .filter(|w| w.category == Some(WaitClass::Memory))
        .filter_map(|wait| wait.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0))
        .sum();
    let share = total.filter(|total| *total > 0.0).map(|total| memory / total);
    // A share needs an amount behind it: 6% of a few seconds of waiting over hours is nobody queueing.
    let pressure = fields.pressure.as_ref();
    let uptime = pressure.and_then(|pressure| pressure.uptime_hours);
    let window = if windowed { fields.workload.as_ref().and_then(Workload::measurement_hours) } else { uptime }
        .filter(|hours| *hours >= culprit_model::time::RATE_MIN_HOURS);
    let signal =
        |key| pressure.and_then(|pressure| pressure.signal(&MetricKey::from_static(key))).map(|signal| signal.value);
    let memory_per_hour = window.map(|h| memory / h);
    let history = share.is_some_and(|share| share >= 0.05) && memory_per_hour.is_some_and(|m| m >= MINUTE_MS);
    // Memory grants alone (RESOURCE_SEMAPHORE), from the wait totals since the server started. The Memory category
    // also holds allocation waits (CMEMTHREAD, MEMORY_ALLOCATION_EXT), which no grant change helps.
    let grant_ms = signal(signal_id::GRANT_WAIT_MS).unwrap_or(0.0);
    let grants_per_hour = uptime.filter(|hours| *hours >= culprit_model::time::RATE_MIN_HOURS).map(|h| grant_ms / h);
    let instance = !scan.server().on(Platform::AzureSqlDatabase);
    let grants = !instance && grants_per_hour.is_some_and(|g| g >= MINUTE_MS);
    let pending = signal(signal_id::MEMORY_GRANTS_PENDING).unwrap_or(0.0);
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
        metrics.push(kit::metric(key!("check.memory_queue.metric.share"), m.share, Unit::Ratio));
        metrics.push(kit::metric(key!("check.memory_queue.metric.per_hour"), m.memory_per_hour, Unit::Ms));
    }
    if m.grants {
        metrics.push(kit::metric(key!("check.memory_queue.metric.grants"), m.grant_ms, Unit::Ms));
    }
    if m.pending > 0.0 {
        metrics.push(kit::metric(key!("check.memory_queue.metric.pending"), m.pending, Unit::Count));
    }
    metrics
}

fn decision(case: MemoryQueue<'_>) -> Decision<MemoryQueue<'_>> {
    let data = match &case.basis {
        QueueBasis::Recorded(recorded) => recorded::decision(recorded),
        QueueBasis::Aggregate(aggregate) => {
            let mut decided = kit::decision((), "server", SubjectKind::Database, case.database);
            decided.evidence.impact.score = culprit_check_kit::ScoreBasis::Explicit(
                culprit_check_kit::severity_score(aggregate.severity)
                    + if aggregate.history { aggregate.share.min(1.0) * 40.0 } else { 0.0 },
            );
            decided.evidence.metrics = metrics(aggregate);
            decided
        }
    };
    data.map_case(|()| case)
}

fn words(wording: &Wording<'_>, case: &MemoryQueue<'_>) -> Words {
    match &case.basis {
        QueueBasis::Aggregate(aggregate) => aggregate_words(aggregate, case),
        QueueBasis::Recorded(recorded) => recorded::words(recorded, wording.profile().grammar()),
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
        f.caveats.push(culprit_check_kit::worker_queue::seen_once());
    }
    f.fix = Some(Fix {
        summary: if m.grant_story {
            t!("check.memory_queue.fix.grants")
        } else {
            t!(
                "check.memory_queue.fix.sample",
                waits = t!("core.dashboard.tile.waits"),
                now = t!("core.dashboard.tile.now")
            )
        },
        sql: None,
        cost: None,
    });
    f.verify = vec![t!(
        "check.memory_queue.verify",
        now = t!("core.dashboard.tile.now"),
        waits = t!("core.dashboard.tile.waits")
    )];
    f
}
