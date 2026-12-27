//! MySQL and MariaDB checks over qualified catalog and measured evidence. Selection of plan and
//! workload ownership happens at admission. Wording reads the selected case, not a Core snapshot.

use crate::MysqlCheck;
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Judges, Scan, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, requirements::Requirement},
    settings::uptime_words,
    workload_finding::total_wait,
};

use culprit_model::{
    Fix, Result, Severity, Unit, catalog_key,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, QueryRef, Subject, SubjectKind},
    format, t,
};

use crate::galera::{ClusterHealth, GroupMember, RecentPause};

/// From here on it's worth a finding when sessions wait for locks, in an hour and over the whole server.
pub(crate) const MINUTE_MS: f64 = 60_000.0;

fn subject(kind: SubjectKind, name: impl Into<String>) -> Subject {
    Subject { kind, name: name.into() }
}

mod config;
pub mod metadata_lock_waits;
pub use config::ConfigDiagnosis;

fn counter_hours(hours: Option<f64>) -> Option<f64> {
    hours.filter(|hours| hours.is_finite() && *hours >= culprit_model::time::RATE_MIN_HOURS)
}

/// A pause at or above this share is worth a finding.
const PAUSED_SHARE: f64 = 0.1;

/// What is wrong with a Galera node or a replication group.
pub enum ClusterCase {
    /// The node can't serve.
    OutOfService(ClusterHealth),
    /// Flow control held the cluster back between two captures.
    PausesNow(ClusterHealth, RecentPause),
    /// Flow control held it back at some time since the node started.
    PausedOnce(ClusterHealth, f64),
    /// These members of a group aren't online.
    Absent(Vec<GroupMember>),
    /// All of so many members are online, and the group can't lose one.
    NoneToSpare(u32),
}

/// A member that joins a group, or comes back to it, is in this state until it has caught up.
const JOINING: &str = "RECOVERING";

impl ClusterCase {
    fn verdict(&self) -> (Severity, Actionability) {
        match self {
            Self::OutOfService(_) => (Severity::Medium, Actionability::NeedsAttention),
            Self::Absent(members) if members.iter().any(|member| member.state != JOINING) => {
                (Severity::Medium, Actionability::NeedsAttention)
            }
            Self::PausesNow(..) | Self::NoneToSpare(_) => (Severity::Low, Actionability::NeedsAttention),
            Self::Absent(_) | Self::PausedOnce(..) => (Severity::Low, Actionability::Information),
        }
    }

    fn paused(&self) -> Option<f64> {
        match self {
            Self::PausesNow(_, pause) => Some(pause.share),
            Self::PausedOnce(_, share) => Some(*share),
            Self::OutOfService(health) => measured_share(health),
            Self::Absent(_) | Self::NoneToSpare(_) => None,
        }
    }
}

fn measured_share(health: &ClusterHealth) -> Option<f64> {
    let share = health.recent_pause.map(|pause| pause.share).or(health.flow_control_paused);
    share.filter(|share| share.is_finite() && (0.0..=1.0).contains(share))
}

fn decide_cluster_reading(health: ClusterHealth) -> Option<ClusterCase> {
    if let Some(members) = health.absent_members {
        return match health.none_to_spare {
            _ if !members.is_empty() => Some(ClusterCase::Absent(members)),
            small => small.map(ClusterCase::NoneToSpare),
        };
    }
    if health.out_of_service() {
        return Some(ClusterCase::OutOfService(health));
    }
    let share = measured_share(&health).filter(|share| *share >= PAUSED_SHARE)?;
    Some(match health.recent_pause {
        Some(pause) => ClusterCase::PausesNow(health, pause),
        None => ClusterCase::PausedOnce(health, share),
    })
}

pub static CLUSTER_HEALTH: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MysqlCheck::ClusterHealth,
        Category::Configuration,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Additional(&[crate::reads::sources::CLUSTER_HEALTH.name])],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.cluster_health.info.title"),
            description: culprit_model::t!("check.cluster_health.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
    declaration.judges = Judges::WholeServerToo;
    declaration
});

pub struct ClusterHealthDiagnosis {
    health: Contributed<Option<ClusterHealth>>,
}

impl ClusterHealthDiagnosis {
    pub fn bind(health: Contributed<Option<ClusterHealth>>) -> Self {
        Self { health }
    }
}

impl Diagnosis for ClusterHealthDiagnosis {
    type Case<'s> = ClusterCase;

    fn declaration(&self) -> &CheckDecl {
        &CLUSTER_HEALTH
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let health = scan.contribution(&self.health)?.clone();
        let database = &scan.server().database;
        Ok(health
            .and_then(decide_cluster_reading)
            .map(|case| Decision {
                subject_key: database.clone(),
                subject: subject(SubjectKind::Database, database),
                evidence: Evidence {
                    metrics: case
                        .paused()
                        .into_iter()
                        .map(|paused| {
                            culprit_check_kit::workload_finding::number(
                                catalog_key!("check.cluster_health.metric.paused"),
                                paused,
                                Unit::Ratio,
                            )
                        })
                        .collect(),
                    ..Evidence::default()
                },
                facts: Default::default(),
                rate_basis: RateBasis::ObservedTotal,
                tense: Tense::Current,
                case,
            })
            .into_iter()
            .collect())
    }

    fn verdict(&self, case: &ClusterCase) -> Verdict {
        let (severity, actionability) = case.verdict();
        Verdict { severity, actionability, confidence: Confidence::High, category: Category::Configuration }
    }

    fn word(&self, _: &Wording<'_>, case: &ClusterCase) -> Words {
        cluster_health_words(case)
    }
}

culprit_check_kit::diagnose!(ClusterHealthDiagnosis);

#[cfg(test)]
pub(crate) fn cluster_check_words(row: &ClusterHealth) -> Option<(Words, Severity, Actionability)> {
    let case = decide_cluster_reading(row.clone())?;
    let (severity, actionability) = case.verdict();
    Some((cluster_health_words(&case), severity, actionability))
}

fn cluster_health_words(case: &ClusterCase) -> Words {
    let (title, summary, impact_label) = match case {
        ClusterCase::OutOfService(health) => (
            t!("check.cluster_health.title.unavailable"),
            [node_state(health), t!("check.cluster_health.summary.unavailable")].join(" "),
            t!("check.cluster_health.impact.unavailable"),
        ),
        ClusterCase::PausesNow(health, pause) => {
            let (share, time) = (format::percent(pause.share), format::duration(pause.seconds * 1000.0));
            (
                t!("check.cluster_health.title.pauses_now", share = &share),
                [t!("check.cluster_health.summary.pauses_now", share = &share, time = time), node_state(health)]
                    .join(" "),
                t!("check.cluster_health.impact.pauses_now", share = &share),
            )
        }
        ClusterCase::PausedOnce(health, _) => (
            t!("check.cluster_health.title.flow_control"),
            [node_state(health), t!("check.cluster_health.summary.flow_control")].join(" "),
            t!("check.cluster_health.impact.flow_control"),
        ),
        ClusterCase::Absent(members) => return absent_words(members),
        ClusterCase::NoneToSpare(members) => return small_group_words(*members),
    };
    Words {
        title,
        summary,
        impact_label,
        metric_labels: case.paused().into_iter().map(|_| t!("check.cluster_health.metric.paused")).collect(),
        fix: Some(Fix { summary: t!("check.cluster_health.fix"), sql: None, cost: None }),
        verify: vec![t!("check.cluster_health.verify")],
        ..Words::default()
    }
}

/// How the node answered when it was asked, for the finding and for the waits.
pub(crate) fn node_state(health: &ClusterHealth) -> String {
    [
        t!(
            "check.cluster_health.summary.status",
            ready = flag(health.ready),
            connected = flag(health.connected),
            primary = flag(health.primary_component)
        ),
        match health.local_state.as_deref() {
            Some(state) => t!("check.cluster_health.summary.local_state", state = state),
            None => t!("check.cluster_health.summary.local_state_unknown"),
        },
    ]
    .join(" ")
}

fn absent_words(members: &[GroupMember]) -> Words {
    let joining = members.iter().all(|member| member.state == JOINING);
    let count = format::count(members.len() as f64);
    let named = members
        .iter()
        .map(|member| t!("check.cluster_health.summary.member", member = member.name.shown(), state = &member.state));
    Words {
        title: if joining {
            t!("check.cluster_health.title.joining", n = members.len(), count = &count)
        } else {
            t!("check.cluster_health.title.absent", n = members.len(), count = &count)
        },
        summary: named
            .chain([if joining {
                t!("check.cluster_health.summary.joining")
            } else {
                t!("check.cluster_health.summary.absent")
            }])
            .collect::<Vec<_>>()
            .join(" "),
        impact_label: t!("check.cluster_health.impact.absent", n = members.len(), count = &count),
        fix: Some(Fix { summary: t!("check.cluster_health.fix_absent"), sql: None, cost: None }),
        verify: vec![t!("check.cluster_health.verify_absent")],
        ..Words::default()
    }
}

fn small_group_words(members: u32) -> Words {
    let count = format::count(f64::from(members));
    let summary =
        [t!("check.cluster_health.summary.none_to_spare", n = members), t!("check.cluster_health.summary.who_left")];
    Words {
        title: t!("check.cluster_health.title.none_to_spare", n = members, count = &count),
        summary: summary.join(" "),
        impact_label: t!("check.cluster_health.impact.none_to_spare"),
        fix: Some(Fix { summary: t!("check.cluster_health.fix_none_to_spare"), sql: None, cost: None }),
        verify: vec![t!("check.cluster_health.verify_none_to_spare")],
        ..Words::default()
    }
}

/// A status the node reports, as the summary's `select` reads it.
fn flag(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

#[derive(Clone)]
pub struct LockQuery {
    pub id: String,
    pub handle: culprit_check_kit::statement_handle::Handle,
    pub total_time_ms: f64,
    pub lock_time_ms: f64,
    /// From the admitted SQL grammar/isolation decision and the source's native lock-time semantics.
    pub eligible: bool,
}
pub struct LockInput<'s> {
    pub counter_hours: Option<f64>,
    pub waits: Option<f64>,
    pub waits_are_per_hour: bool,
    pub total_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub workload_hours: Option<f64>,
    pub workload_ms: Option<f64>,
    pub queries: &'s [LockQuery],
}

pub struct RowLockWaits {
    count: f64,
    total_ms: f64,
    avg_ms: f64,
    per_hour_ms: f64,
    share: Option<f64>,
    top: Option<LockQuery>,
    owns_top: bool,
    severity: Severity,
}

impl RowLockWaits {
    pub fn verdict(&self) -> Severity {
        self.severity
    }
}

pub fn decide_row_lock_waits(input: &LockInput<'_>) -> Option<RowLockWaits> {
    let hours = counter_hours(input.counter_hours)?;
    let waits = input.waits.filter(|v| v.is_finite() && *v >= 0.0)?;
    let total_ms = input.total_ms.filter(|v| v.is_finite() && *v >= 0.0)?;
    let avg_ms = input.avg_ms.filter(|v| v.is_finite() && *v >= 0.0)?;
    let count = if input.waits_are_per_hour { waits * hours } else { waits };
    let per_hour_ms = total_ms / hours;
    if per_hour_ms < MINUTE_MS {
        return None;
    }
    let share = counter_hours(input.workload_hours)
        .zip(input.workload_ms.filter(|total| total.is_finite() && *total > 0.0))
        .map(|(hours, total)| per_hour_ms / (total / hours));
    let top = input
        .queries
        .iter()
        .filter(|query| query.eligible && query.lock_time_ms.is_finite() && query.lock_time_ms > 0.0)
        .max_by(|a, b| a.lock_time_ms.total_cmp(&b.lock_time_ms))
        .map(|query| (query, query.lock_time_ms));
    let named =
        top.filter(|(query, ms)| query.total_time_ms > 0.0 && ms / query.total_time_ms >= 0.5).map(|(query, _)| query);
    let severity = if named.is_some() && (per_hour_ms >= 10.0 * MINUTE_MS || share.is_some_and(|share| share >= 0.1)) {
        Severity::Medium
    } else {
        Severity::Low
    };
    Some(RowLockWaits {
        count,
        total_ms,
        avg_ms,
        per_hour_ms,
        share,
        top: top.map(|(query, _)| query.clone()),
        owns_top: named.is_some(),
        severity,
    })
}

pub static ROW_LOCK_WAITS: LazyLock<CheckDecl> = LazyLock::new(|| {
    use culprit_model::resources::signal_id;
    let mut declaration = CheckDecl::new(
        MysqlCheck::RowLockWaits,
        Category::Queries,
        culprit_check_kit::who::LOCK_TIME,
        &[Requirement::WholeServer(&[signal_id::ROW_LOCK_WAITS, signal_id::ROW_LOCK_TIME, signal_id::ROW_LOCK_AVG])],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.row_lock_waits.info.title"),
            description: culprit_model::t!("check.row_lock_waits.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration
});

pub struct RowLockWaitsDiagnosis;

impl Diagnosis for RowLockWaitsDiagnosis {
    type Case<'s> = RowLockFinding;

    fn declaration(&self) -> &CheckDecl {
        &ROW_LOCK_WAITS
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        use culprit_model::resources::signal_id;
        let fields = scan.base().fields();
        let Some(pressure) = &fields.pressure else { return Ok(Vec::new()) };
        let waits = pressure.signal(&culprit_model::MetricKey::from_static(signal_id::ROW_LOCK_WAITS));
        let since_start = waits.and_then(|signal| signal.hours_at_most(fields.taken_at.as_str()));
        let workload = fields.workload.as_ref();
        let serializable = ["transaction_isolation", "tx_isolation"].into_iter().any(|name| {
            scan.base().setting(name).is_some_and(|setting| setting.value.to_ascii_uppercase().contains("SERIALIZABLE"))
        });
        let owner = culprit_model::ResolvedServer::open(scan.server(), scan.engine())?;
        let timing = crate::lock_capture::inflated_lock_time(owner, &fields.settings);
        let mut queries = Vec::new();
        for (_, query) in scan.application_queries() {
            let read_only = culprit_model::sql::reads_only_for_grammar(&query.text, scan.engine());
            if (read_only && !serializable) || timing.as_ref().is_some_and(|rule| rule.counts_run(query)) {
                continue;
            }
            let lock_time_ms = query
                .waits
                .iter()
                .filter(|wait| wait.category == Some(culprit_model::waits::WaitClass::Lock))
                .filter_map(|wait| wait.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0))
                .sum::<f64>();
            if lock_time_ms > 0.0 {
                queries.push(LockQuery {
                    id: query.id.clone(),
                    handle: scan.plan_rules().query_handle_of(query, scan.engine().grammar()),
                    total_time_ms: query.total_time_ms,
                    lock_time_ms,
                    eligible: true,
                });
            }
        }
        let Some(waits) = decide_row_lock_waits(&LockInput {
            counter_hours: waits.and_then(|s| s.counted_hours).or(since_start),
            waits: waits.map(|s| s.value),
            waits_are_per_hour: waits.is_some_and(|s| s.unit == culprit_model::resources::SignalUnit::PerHour),
            total_ms: pressure
                .signal(&culprit_model::MetricKey::from_static(signal_id::ROW_LOCK_TIME))
                .map(|s| s.value),
            avg_ms: pressure.signal(&culprit_model::MetricKey::from_static(signal_id::ROW_LOCK_AVG)).map(|s| s.value),
            workload_hours: workload.and_then(culprit_model::workload::Workload::measurement_hours),
            workload_ms: workload.map(|w| w.total_time_ms),
            queries: &queries,
        }) else {
            return Ok(Vec::new());
        };
        let refs = waits
            .top
            .as_ref()
            .filter(|_| waits.owns_top)
            .map(|q| QueryRef { id: q.id.clone(), plan_node: None, note: None })
            .into_iter()
            .collect();
        let number = culprit_check_kit::workload_finding::number;
        let profile = scan.engine().spec();
        let product = profile.product(&scan.server().product).map_or_else(|| profile.label(), |p| p.label);
        Ok(vec![Decision {
            subject_key: "server".into(),
            subject: subject(SubjectKind::Database, &scan.server().database),
            evidence: Evidence {
                metrics: vec![
                    number(catalog_key!("check.row_lock_waits.metric.waits"), waits.count, Unit::Count),
                    number(catalog_key!("check.row_lock_waits.metric.time"), waits.total_ms, Unit::Ms),
                    number(catalog_key!("check.row_lock_waits.metric.average"), waits.avg_ms, Unit::Ms),
                ],
                queries: refs,
                ..Default::default()
            },
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: RowLockFinding { waits, product, since_start },
        }])
    }

    fn verdict(&self, case: &RowLockFinding) -> Verdict {
        Verdict {
            severity: case.waits.verdict(),
            confidence: Confidence::Medium,
            category: Category::Queries,
            actionability: Default::default(),
        }
    }

    fn word(&self, _: &Wording<'_>, case: &RowLockFinding) -> Words {
        row_lock_words(&case.waits, case.product, case.since_start)
    }
}

culprit_check_kit::diagnose!(RowLockWaitsDiagnosis);

pub struct RowLockFinding {
    waits: RowLockWaits,
    product: &'static str,
    /// The hours since the server started.
    since_start: Option<f64>,
}

fn row_lock_words(r: &RowLockWaits, engine: &str, since_start: Option<f64>) -> Words {
    let total = total_wait(r.total_ms);
    let average = format::duration(r.avg_ms);
    let title = t!(
        "check.row_lock_waits.title",
        total = &total,
        since = uptime_words(since_start, engine, false),
        average = &average
    );
    let since = uptime_words(since_start, engine, true);
    let (count, per_hour) = (format::count(r.count), format::duration(r.per_hour_ms));
    let mut summary = vec![match r.share {
        Some(s) => t!(
            "check.row_lock_waits.summary.waits_share",
            since = since,
            count = count,
            total = &total,
            average = &average,
            per_hour = per_hour,
            share = format::percent(s.min(9.99))
        ),
        None => t!(
            "check.row_lock_waits.summary.waits",
            since = since,
            count = count,
            total = &total,
            average = &average,
            per_hour = per_hour
        ),
    }];
    if let Some(q) = &r.top {
        summary.push(t!(
            "check.row_lock_waits.summary.longest",
            query = q.handle.words(),
            time = format::duration(q.lock_time_ms)
        ));
    }
    summary.push(t!("check.row_lock_waits.summary.causes"));
    Words {
        title,
        summary: summary.join(" "),
        impact_label: t!("check.row_lock_waits.impact", per_hour = format::duration(r.per_hour_ms)),
        metric_labels: vec![
            t!("check.row_lock_waits.metric.waits"),
            t!("check.row_lock_waits.metric.time"),
            t!("check.row_lock_waits.metric.average"),
        ],
        caveats: vec![t!("check.row_lock_waits.caveat.server_wide", engine = engine)],
        fix: Some(Fix { summary: t!("check.row_lock_waits.fix"), sql: None, cost: None }),
        verify: vec![t!(
            "check.row_lock_waits.verify",
            waits = t!("core.dashboard.tile.waits"),
            now = t!("core.dashboard.tile.now")
        )],
        ..Words::default()
    }
}

pub fn stopped_replica_advice() -> String {
    t!("check.replica_lag.fix.stopped_mysql")
}

pub const CLEANUP_CHECK_WORDS: culprit_check_kit::maintenance::CleanupWords =
    culprit_check_kit::maintenance::CleanupWords {
        title: |session, open| culprit_model::t!("check.held_cleanup.title.mysql", session = session, open = open),
        summary: || culprit_model::t!("check.held_cleanup.summary.mysql"),
    };

/// Explain which native wait history the original scan could record.
pub fn wait_report_notes(server: &culprit_model::ServerInfo) -> Vec<String> {
    if !server.has(culprit_model::Capability::PerformanceSchema) {
        vec![t!(
            "view.waits.note.mysql_no_performance_schema",
            server = culprit_mysql_portable::PROFILE.server_name(server),
            now = t!("core.dashboard.tile.now")
        )]
    } else {
        vec![t!("view.waits.note.mysql", server = culprit_mysql_portable::PROFILE.server_name(server))]
    }
}
