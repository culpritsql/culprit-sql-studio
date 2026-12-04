//! Replication states and native lag, with WAL retained by slots without a current consumer.

use super::*;
use crate::checks::pressure::kit;
use crate::evidence::Requirement as Evidence;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, Scan, Verdict, Wording, Words,
    evidence::Requirement,
};
use culprit_model::{
    CheckId, Engine, Result, ServerInfo,
    finding::{Actionability, DashboardSignalSlot, FindingRole},
};
use std::sync::LazyLock;

const ID: &str = "replica-lag";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Configuration);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().operational_signals);
    declaration.refine_role = Some(FindingRole::ReplicaLag);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ReplicaLag);
    // The presence of normalized rows alone cannot qualify complete native replication coverage.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration
});

pub(crate) struct ReplicaLagDiagnosis;

impl Diagnosis for ReplicaLagDiagnosis {
    type Case<'s> = Lagging<'s>;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let Some(pressure) = scan.base().fields().pressure.as_ref() else { return Ok(Vec::new()) };
        Ok(cases(&pressure.replicas, scan.server(), scan.engine()).into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(ReplicaLagDiagnosis);

pub fn replica_lag_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.replica_lag.info.title"),
        category: Category::Configuration,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.replica_lag.info.description"),
    }
}

check!(
    ReplicaLagCheck: replica_lag_info, select = roster,
    decide = lagging, policy = admitted,
    render = replica_lag_finding,
    case<'s> = Lagging<'s>,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

/// How a replica, a consumer or this server stands, as replica-lag reads it.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum ReplicaStatus {
    /// Replication failed or can't connect: the copy stopped with an error, or a standby meant to stream has no
    /// receiver.
    Stopped,
    /// Both threads report No without a recorded error. The source does not establish why or expected intent.
    ThreadsStopped,
    /// Behind by this many seconds beyond any configured delay (or by bytes, when that is all the engine says).
    Behind(Lag),
    Fine,
}

/// How far behind a replica is, as the engine measures it.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Lag {
    /// Seconds beyond any configured delay.
    Seconds(f64),
    /// Bytes not yet applied, when the engine gives no time.
    Bytes(f64),
}

pub(super) fn replica_status(r: &Replica) -> ReplicaStatus {
    // Group Replication's own channels idle by design; the group reports its members elsewhere.
    if r.name.to_ascii_lowercase().starts_with("group_replication_") {
        return ReplicaStatus::Fine;
    }
    match r.condition {
        ReplicaCondition::ThreadsStopped => return ReplicaStatus::ThreadsStopped,
        c if c.is_stopped() => return ReplicaStatus::Stopped,
        _ => {}
    }
    let seconds = r.lag_seconds;
    // A configured delay keeps WAL waiting on purpose: only the seconds beyond it say whether it is behind.
    let bytes = r.lag_bytes.filter(|_| r.delay_seconds.is_none() && seconds.is_none_or(|s| s > 0.0));
    if !(seconds.is_some_and(|s| s >= 30.0) || bytes.is_some_and(|b| b >= GB)) {
        return ReplicaStatus::Fine;
    }
    // The lag it is behind by: the seconds the engine measures, else the bytes it hasn't applied.
    match (seconds, r.lag_bytes) {
        (Some(s), _) => ReplicaStatus::Behind(Lag::Seconds(s)),
        (None, Some(b)) => ReplicaStatus::Behind(Lag::Bytes(b)),
        (None, None) => ReplicaStatus::Fine,
    }
}

/// How far behind, as a sentence says it: "2 min", "1.5 GB of log".
fn lag_words(lag: Lag) -> String {
    match lag {
        Lag::Seconds(s) => format::duration(s * 1000.0),
        Lag::Bytes(b) => t!("check.replica_lag.lag_bytes", bytes = format::bytes(b)),
    }
}

/// Native replication states and slot retention points; inactivity alone does not establish abandonment.
pub enum Lagging<'s> {
    Replica { replica: &'s Replica, status: ReplicaStatus, kind: culprit_core::engines::ReplicaLagKind },
    Slot(InactiveSlot<'s>),
    LostSlot(&'s Replica),
}

/// An inactive replication slot that keeps a gigabyte or more of WAL, and what can cap it.
pub struct InactiveSlot<'s> {
    slot: &'s Replica,
    kept: f64,
    logical: bool,
    /// max_slot_wal_keep_size caps what it keeps (13+).
    capped: bool,
    /// The scan read whether something caps it.
    cap_known: bool,
    /// The server can cap what slots keep: PostgreSQL 13 and later.
    can_cap: bool,
    severity: Severity,
    actionability: culprit_core::Actionability,
}

fn lagging(snapshot: &Snapshot, access: EngineAccess) -> Vec<Lagging<'_>> {
    let Some(p) = snapshot.pressure.as_ref() else { return Vec::new() };
    cases(&p.replicas, &snapshot.server, access.resolved().expect("check access is admitted"))
}

fn cases<'s>(replicas: &'s [Replica], server: &ServerInfo, engine: Engine) -> Vec<Lagging<'s>> {
    replicas
        .iter()
        .filter_map(|r| match r.role {
            ReplicaRole::Slot if r.wal_status.as_deref() == Some("lost") => Some(Lagging::LostSlot(r)),
            ReplicaRole::Slot => inactive_slot(server, r).map(Lagging::Slot),
            _ => stopped_or_behind(server, r).map(|status| Lagging::Replica {
                replica: r,
                status,
                kind: engine.spec().replica_lag_kind(),
            }),
        })
        .collect()
}

/// How a replica, a logical consumer or this server stands, when it is stopped or behind.
fn stopped_or_behind(server: &ServerInfo, r: &Replica) -> Option<ReplicaStatus> {
    // A logical consumer of another database on this server is that database's lag (its slot, kept server-wide, is
    // still reported as a slot).
    if r.is_logical() && r.database.as_deref().is_some_and(|d| !d.eq_ignore_ascii_case(&server.database)) {
        return None;
    }
    Some(replica_status(r)).filter(|s| *s != ReplicaStatus::Fine)
}

/// An inactive replication slot with a current-to-restart WAL position distance of at least a gigabyte.
/// Inactivity does not establish abandonment, growth, disk occupancy or pressure. Only a native unreserved state
/// establishes that the slot has lost its reservation; a lost slot is handled separately above.
fn inactive_slot<'s>(server: &ServerInfo, r: &'s Replica) -> Option<InactiveSlot<'s>> {
    let kept = r.lag_bytes.filter(|b| *b >= GB)?;
    if r.condition != ReplicaCondition::SlotInactive || r.wal_status.as_deref() == Some("lost") {
        return None;
    }
    // safe_wal_size exists from 13 and is empty when nothing caps what slots keep.
    let capped = r.safe_wal_bytes.is_some();
    let (severity, actionability) = match r.wal_status.as_deref() {
        Some("unreserved") => (Severity::Medium, culprit_core::Actionability::NeedsAttention),
        _ => (Severity::Low, culprit_core::Actionability::Information),
    };
    Some(InactiveSlot {
        slot: r,
        kept,
        logical: r.is_logical(),
        capped,
        cap_known: r.wal_status.is_some(),
        // Before 13 nothing can cap a slot; from 13 the scan reads whether something does, unless the read failed.
        can_cap: culprit_core::version_at_least(&server.version, [13, 0, 0]),
        severity,
        actionability,
    })
}

fn verdict(case: &Lagging<'_>) -> Verdict {
    let (severity, actionability) = match case {
        Lagging::Replica { status: ReplicaStatus::Stopped, .. } => (Severity::High, Actionability::OptionalImprovement),
        Lagging::Replica { status: ReplicaStatus::ThreadsStopped, .. } => (Severity::Low, Actionability::Information),
        Lagging::Replica { replica, status: ReplicaStatus::Behind(_), .. } => (
            if replica.lag_seconds.is_some_and(|seconds| seconds >= 600.0) { Severity::High } else { Severity::Medium },
            Actionability::OptionalImprovement,
        ),
        Lagging::Replica { status: ReplicaStatus::Fine, .. } => (Severity::Low, Actionability::OptionalImprovement),
        Lagging::Slot(slot) => (slot.severity, slot.actionability),
        Lagging::LostSlot(_) => (Severity::Medium, Actionability::NeedsAttention),
    };
    Verdict { severity, confidence: Confidence::High, category: Category::Configuration, actionability }
}

fn metrics(case: &Lagging<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = Vec::new();
    match case {
        Lagging::Replica { replica, status: ReplicaStatus::Behind(_), .. } => {
            metrics.extend(
                [
                    (key!("check.replica_lag.metric.behind_by"), replica.lag_seconds.map(|n| n * 1000.0), Unit::Ms),
                    (key!("check.replica_lag.metric.not_applied"), replica.lag_bytes, Unit::Bytes),
                    (key!("check.replica_lag.metric.delayed_by"), replica.delay_seconds.map(|n| n * 1000.0), Unit::Ms),
                ]
                .into_iter()
                .filter_map(|(key, value, unit)| Some(kit::number(key, value?, unit))),
            );
        }
        Lagging::Slot(slot) => {
            metrics.push(kit::number(key!("check.replica_lag.metric.wal_kept"), slot.kept, Unit::Bytes));
            if let Some(seconds) = slot.slot.inactive_seconds {
                metrics.push(kit::number(
                    key!("check.replica_lag.metric.without_consumer"),
                    seconds * 1000.0,
                    Unit::Ms,
                ));
            }
            if let Some(bytes) = slot.slot.safe_wal_bytes {
                metrics.push(kit::number(key!("check.replica_lag.metric.wal_left"), bytes, Unit::Bytes));
            }
        }
        _ => {}
    }
    metrics
}

fn decision(case: Lagging<'_>) -> Decision<Lagging<'_>> {
    let replica = match &case {
        Lagging::Replica { replica, .. } | Lagging::LostSlot(replica) => replica,
        Lagging::Slot(slot) => slot.slot,
    };
    Decision {
        subject_key: replica.name.clone(),
        subject: subject(SubjectKind::Database, &replica.name),
        evidence: CheckEvidence { metrics: metrics(&case), ..Default::default() },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(case: &Lagging<'_>) -> Words {
    let mut words = match case {
        Lagging::Replica { replica, status, kind } => replica_words(replica, *status, *kind),
        Lagging::Slot(slot) => slot_words(slot),
        Lagging::LostSlot(slot) => lost_slot_words(slot),
    };
    words.metric_labels = metrics(case)
        .iter()
        .filter_map(|metric| metric.key.as_ref())
        .map(|key| culprit_core::i18n::t(key.as_str(), &[]))
        .collect();
    words
}

fn replica_lag_finding(_: &Snapshot, case: Lagging<'_>) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}

/// A replica, a logical consumer or this server, stopped or behind.
fn replica_words(r: &Replica, status: ReplicaStatus, lag_kind: culprit_core::engines::ReplicaLagKind) -> Words {
    let pg = lag_kind == culprit_core::engines::ReplicaLagKind::WalSlots;
    let mysql = lag_kind == culprit_core::engines::ReplicaLagKind::BinlogRelay;
    let consumer = r.is_logical();
    let mut words = Words::default();
    let state = r.state_words().unwrap_or_default();
    match status {
        ReplicaStatus::ThreadsStopped => {
            words.title = t!("check.replica_lag.title.threads_stopped");
            words.summary = t!("check.replica_lag.summary.threads_stopped");

            words.fix = Some(Fix { summary: t!("check.replica_lag.fix.threads_stopped"), sql: None, cost: None });
        }
        ReplicaStatus::Stopped => {
            words.title = match r.role {
                ReplicaRole::ThisServer => t!("check.replica_lag.title.stopped_this_server", state = &state),
                _ if consumer => t!("check.replica_lag.title.stopped_consumer", name = &r.name, state = &state),
                _ => t!("check.replica_lag.title.stopped_replica", name = &r.name, state = &state),
            };
            let mut summary = Vec::new();
            if let Some(e) = &r.error {
                summary.push(t!("check.replica_lag.summary.last_error", error = e));
            }
            summary.push(if r.condition == ReplicaCondition::NotReceiving && r.role == ReplicaRole::ThisServer {
                t!("check.replica_lag.summary.no_receiver")
            } else {
                t!("check.replica_lag.summary.stopped")
            });
            words.summary = summary.join(" ");

            words.fix = Some(Fix {
                summary: if mysql {
                    t!("check.replica_lag.fix.stopped_mysql")
                } else {
                    t!("check.replica_lag.fix.stopped")
                },
                sql: None,
                cost: None,
            });
        }
        ReplicaStatus::Fine => {}
        ReplicaStatus::Behind(lag) => {
            let lag = lag_words(lag);
            if consumer {
                words.title = t!("check.replica_lag.title.consumer_behind", name = &r.name, lag = &lag);
                words.summary = t!("check.replica_lag.summary.consumer_behind", name = &r.name, lag = &lag);
                words.fix = Some(Fix { summary: t!("check.replica_lag.fix.consumer_behind"), sql: None, cost: None });
            } else {
                words.title = match r.role {
                    ReplicaRole::ThisServer => t!("check.replica_lag.title.this_server_behind", lag = &lag),
                    _ => t!("check.replica_lag.title.replica_behind", name = &r.name, lag = &lag),
                };
                let mut summary = vec![if pg {
                    t!("check.replica_lag.summary.behind_replay", lag = &lag)
                } else {
                    t!("check.replica_lag.summary.behind", lag = &lag)
                }];
                if let Some(d) = r.delay_seconds {
                    summary.push(t!(
                        "check.replica_lag.summary.delayed",
                        delay = format::duration(d * 1000.0),
                        setting = if pg { "recovery_min_apply_delay" } else { "SOURCE_DELAY" }
                    ));
                }
                words.summary = summary.join(" ");
                words.fix = Some(Fix { summary: t!("check.replica_lag.fix.behind"), sql: None, cost: None });
            }
        }
    }

    words.impact_label = match status {
        ReplicaStatus::Behind(lag) => t!("check.replica_lag.impact.behind", lag = lag_words(lag)),
        _ => r.state_words().unwrap_or_else(|| t!("check.replica_lag.impact.stopped")),
    };

    words.verify = vec![match status {
        ReplicaStatus::ThreadsStopped => t!("check.replica_lag.verify.threads_stopped"),
        _ => t!("check.replica_lag.verify.lag"),
    }];
    words
}

/// An inactive replication slot that keeps WAL.
fn slot_words(slot: &InactiveSlot<'_>) -> Words {
    let InactiveSlot { slot: r, kept, logical, capped, cap_known, can_cap, .. } = *slot;
    let mut words = Words::default();
    words.title = if logical {
        t!("check.replica_lag.title.logical_slot", name = &r.name, kept = format::bytes(kept))
    } else {
        t!("check.replica_lag.title.physical_slot", name = &r.name, kept = format::bytes(kept))
    };
    let mut summary = vec![match r.inactive_seconds {
        Some(s) => t!("check.replica_lag.summary.slot_idle_for", name = &r.name, idle = format::duration(s * 1000.0)),
        None => t!("check.replica_lag.summary.slot_no_consumer", name = &r.name),
    }];
    summary.push(if logical {
        t!("check.replica_lag.summary.slot_logical")
    } else {
        t!("check.replica_lag.summary.slot_physical")
    });
    summary.push(match (capped, cap_known, can_cap) {
        (true, _, _) => {
            t!("check.replica_lag.summary.slot_capped", left = format::bytes(r.safe_wal_bytes.unwrap_or(0.0)))
        }
        (false, true, _) => t!("check.replica_lag.summary.slot_uncapped"),
        (false, false, true) => t!("check.replica_lag.summary.slot_cap_unknown"),
        (false, false, false) => t!("check.replica_lag.summary.slot_cannot_cap"),
    });
    words.summary = summary.join(" ");

    let quoted = r.name.replace('\'', "''");
    let sql = slot_inspection_sql(&quoted);
    let fix =
        if logical { t!("check.replica_lag.fix.logical_slot") } else { t!("check.replica_lag.fix.physical_slot") };
    words.fix = Some(Fix { summary: fix, sql: Some(sql), cost: None });

    words.impact_label = t!("check.replica_lag.impact.wal_kept", kept = format::bytes(kept));

    words.verify = vec![if logical {
        t!("check.replica_lag.verify.logical_slot")
    } else {
        t!("check.replica_lag.verify.physical_slot")
    }];
    words
}

fn lost_slot_words(slot: &Replica) -> Words {
    let mut words = Words::default();
    words.title = t!("check.replica_lag.title.lost_slot", name = &slot.name);
    words.summary = t!("check.replica_lag.summary.lost_slot");
    words.impact_label = t!("check.replica_lag.impact.lost_slot");

    words.fix = Some(Fix {
        summary: t!("check.replica_lag.fix.lost_slot"),
        sql: Some(slot_inspection_sql(&slot.name.replace('\'', "''"))),
        cost: None,
    });
    words.verify = vec![t!("check.replica_lag.verify.lost_slot")];

    words
}

fn slot_inspection_sql(quoted_name: &str) -> String {
    format!(
        "SELECT slot_name,slot_type,active,active_pid,restart_lsn,confirmed_flush_lsn \
        ,pg_catalog.to_jsonb(s)->>'wal_status' AS wal_status \
        ,pg_catalog.to_jsonb(s)->>'invalidation_reason' AS invalidation_reason \
        FROM pg_catalog.pg_replication_slots s WHERE slot_name='{quoted_name}';"
    )
}
