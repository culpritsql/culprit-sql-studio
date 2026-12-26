//! Distinguish replication stop, observed lag, and authenticated slot retention.

use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, Scan, SharedCheck, Verdict, Wording,
    Words, evidence::requirements::Requirement, workload_finding::number,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, DashboardSignalSlot, FindingRole, Subject, SubjectKind,
};
use culprit_model::resources::{REPLICA_BEHIND_BYTES, Replica, ReplicaCondition, ReplicaRole};
use culprit_model::{
    Engine, EngineRefusal, Fix, LocalizedText, ReplicaLagKind, Result, ServerInfo, Severity, Unit, format, key,
    message, t,
};

const FAR_BEHIND: f64 = REPLICA_BEHIND_BYTES as f64;

#[derive(Clone, Copy, Default)]
pub struct NativeAdvice {
    pub stopped: Option<fn() -> String>,
    pub inspect_slot: Option<fn(&str) -> culprit_model::AdviceSql>,
    /// Whether a server that feeds a copy is told by its engine how many seconds the copy is late.
    pub measures_seconds: Option<fn(&ServerInfo) -> bool>,
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::ReplicaLag,
        Category::Configuration,
        culprit_check_kit::who::REPLICA,
        &[Requirement::Replicas],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.replica_lag.info.title"),
            description: culprit_model::t!("check.replica_lag.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.refine_role = Some(FindingRole::ReplicaLag);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ReplicaLag);
    declaration
});

pub struct ReplicaLagDiagnosis {
    owner: Engine,
    advice: NativeAdvice,
}

impl ReplicaLagDiagnosis {
    pub fn bind(owner: Engine, advice: NativeAdvice) -> Self {
        Self { owner, advice }
    }
}

impl Diagnosis for ReplicaLagDiagnosis {
    type Case<'s> = Lagging<'s>;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        if !std::ptr::eq(self.owner.spec(), scan.engine().spec()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let Some(pressure) = &scan.base().fields().pressure else { return Ok(Vec::new()) };
        Ok(cases(&pressure.replicas, scan.server(), scan.engine(), self.advice).into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }
    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, self.advice)
    }
}

culprit_check_kit::diagnose!(ReplicaLagDiagnosis);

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

fn replica_status(r: &Replica) -> ReplicaStatus {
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
    if !(seconds.is_some_and(|s| s >= 30.0) || bytes.is_some_and(|b| b >= FAR_BEHIND)) {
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
    Replica {
        replica: &'s Replica,
        status: ReplicaStatus,
        kind: ReplicaLagKind,
        /// The scan lacks what could show that the copy isn't late, or that its lag is another database's.
        unread: bool,
    },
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
    actionability: Actionability,
}

enum Trouble<'s> {
    LostSlot,
    Slot(InactiveSlot<'s>),
    Copy(ReplicaStatus),
}

fn trouble<'s>(r: &'s Replica, server: &ServerInfo, advice: NativeAdvice) -> Option<Trouble<'s>> {
    match r.role {
        ReplicaRole::Slot if advice.inspect_slot.is_none() => None,
        ReplicaRole::Slot if r.wal_status.as_deref() == Some("lost") => Some(Trouble::LostSlot),
        ReplicaRole::Slot => inactive_slot(server, r).map(Trouble::Slot),
        _ => stopped_or_behind(server, r).map(Trouble::Copy),
    }
}

fn cases<'s>(replicas: &'s [Replica], server: &ServerInfo, engine: Engine, advice: NativeAdvice) -> Vec<Lagging<'s>> {
    let kind = engine.spec().replica_lag_kind();
    let case = |r: &'s Replica| {
        Some(match trouble(r, server, advice)? {
            Trouble::LostSlot => Lagging::LostSlot(r),
            Trouble::Slot(slot) => Lagging::Slot(slot),
            Trouble::Copy(status) => {
                Lagging::Replica { replica: r, status, kind, unread: is_unread(server, r, kind, advice) }
            }
        })
    };
    replicas.iter().filter_map(case).collect()
}

/// The copies that a saved capture may judge.
pub struct Lasting<Row> {
    pub copies: Vec<(Row, Replica)>,
    /// A copy is in trouble in this capture and wasn't in the one before.
    pub unconfirmed: bool,
}

impl<Row> Lasting<Row> {
    /// A copy is often late for a moment. Saved captures come every few minutes, so there it becomes a finding only
    /// when the capture before shows it too.
    pub fn between(before: &[Replica], now: Vec<(Row, Replica)>, server: &ServerInfo, advice: NativeAdvice) -> Self {
        let in_trouble = |copy: &Replica| trouble(copy, server, advice).is_some();
        let same = |a: &Replica, b: &Replica| (a.role, &a.name, &a.database) == (b.role, &b.name, &b.database);
        let known = |copy: &Replica| before.iter().any(|earlier| same(earlier, copy) && in_trouble(earlier));
        let seen = now.len();
        let copies: Vec<_> = now.into_iter().filter(|(_, copy)| !in_trouble(copy) || known(copy)).collect();
        Self { unconfirmed: copies.len() < seen, copies }
    }
}

pub fn missing_confirmation() -> LocalizedText {
    message!("check.replica_lag.unconfirmed").into()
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

/// Only the server that feeds a copy is told the seconds and whose consumer it is. A standby knows its bytes alone.
fn is_unread(server: &ServerInfo, r: &Replica, kind: ReplicaLagKind, advice: NativeAdvice) -> bool {
    let no_seconds = r.lag_seconds.is_none() && advice.measures_seconds.is_some_and(|measures| measures(server));
    let no_database = r.logical.is_none_or(|logical| logical && r.database.is_none());
    r.role == ReplicaRole::Replica && (no_seconds || kind == ReplicaLagKind::WalSlots && no_database)
}

/// An inactive replication slot with a current-to-restart WAL position distance of at least a gigabyte.
/// Inactivity does not establish abandonment, growth, disk occupancy or pressure. Only a native unreserved state
/// establishes that the slot has lost its reservation; a lost slot is handled separately above.
fn inactive_slot<'s>(server: &ServerInfo, r: &'s Replica) -> Option<InactiveSlot<'s>> {
    let kept = r.lag_bytes.filter(|b| *b >= FAR_BEHIND)?;
    if r.condition != ReplicaCondition::SlotInactive || r.wal_status.as_deref() == Some("lost") {
        return None;
    }
    // safe_wal_size exists from 13 and is empty when nothing caps what slots keep.
    let capped = r.safe_wal_bytes.is_some();
    let (severity, actionability) = match r.wal_status.as_deref() {
        Some("unreserved") => (Severity::Medium, Actionability::NeedsAttention),
        _ => (Severity::Low, Actionability::Information),
    };
    Some(InactiveSlot {
        slot: r,
        kept,
        logical: r.is_logical(),
        capped,
        cap_known: r.wal_status.is_some(),
        // Before 13 nothing can cap a slot; from 13 the scan reads whether something does, unless the read failed.
        can_cap: culprit_model::version_at_least(&server.version, [13, 0, 0]),
        severity,
        actionability,
    })
}

fn verdict(case: &Lagging<'_>) -> Verdict {
    let (severity, actionability) = match case {
        Lagging::Replica { status: ReplicaStatus::Stopped, .. } => (Severity::High, Actionability::OptionalImprovement),
        Lagging::Replica { status: ReplicaStatus::ThreadsStopped, .. } => (Severity::Low, Actionability::Information),
        Lagging::Replica { status: ReplicaStatus::Behind(_), unread: true, .. } => {
            (Severity::Low, Actionability::OptionalImprovement)
        }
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
                .filter_map(|(key, value, unit)| Some(number(key, value?, unit))),
            );
        }
        Lagging::Slot(slot) => {
            metrics.push(number(key!("check.replica_lag.metric.wal_kept"), slot.kept, Unit::Bytes));
            if let Some(seconds) = slot.slot.inactive_seconds {
                metrics.push(number(key!("check.replica_lag.metric.without_consumer"), seconds * 1000.0, Unit::Ms));
            }
            if let Some(bytes) = slot.slot.safe_wal_bytes {
                metrics.push(number(key!("check.replica_lag.metric.wal_left"), bytes, Unit::Bytes));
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
        subject: Subject { kind: SubjectKind::Database, name: replica.name.clone() },
        evidence: CheckEvidence { metrics: metrics(&case), ..Default::default() },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(case: &Lagging<'_>, advice: NativeAdvice) -> Words {
    let mut words = match case {
        Lagging::Replica { replica, status, kind, .. } => replica_words(replica, *status, *kind, advice),
        Lagging::Slot(slot) => slot_words(slot, advice),
        Lagging::LostSlot(slot) => lost_slot_words(slot, advice),
    };
    words.metric_labels = metrics(case)
        .iter()
        .filter_map(|metric| metric.key.as_ref())
        .map(|key| culprit_model::i18n::t(key.as_str(), &[]))
        .collect();
    words
}

/// A replica, a logical consumer or this server, stopped or behind.
fn replica_words(r: &Replica, status: ReplicaStatus, lag_kind: ReplicaLagKind, advice: NativeAdvice) -> Words {
    let measures_replay = lag_kind == ReplicaLagKind::WalSlots;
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
                summary.push(culprit_model::message!(
                    "check.replica_lag.summary.last_error",
                    error = culprit_model::i18n::MessageValue::EngineError(e.clone())
                ));
            }
            summary.push(if r.condition == ReplicaCondition::NotReceiving && r.role == ReplicaRole::ThisServer {
                culprit_model::message!("check.replica_lag.summary.no_receiver")
            } else {
                culprit_model::message!("check.replica_lag.summary.stopped")
            });
            words.summary = culprit_model::i18n::Message::paragraph(summary).render();
            words.fix = Some(Fix {
                summary: advice.stopped.map_or_else(|| t!("check.replica_lag.fix.stopped"), |word| word()),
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
                let mut summary = vec![if measures_replay {
                    t!("check.replica_lag.summary.behind_replay", lag = &lag)
                } else {
                    t!("check.replica_lag.summary.behind", lag = &lag)
                }];
                if let Some(d) = r.delay_seconds {
                    summary.push(t!(
                        "check.replica_lag.summary.delayed",
                        delay = format::duration(d * 1000.0),
                        setting = if measures_replay { "recovery_min_apply_delay" } else { "SOURCE_DELAY" }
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
fn slot_words(slot: &InactiveSlot<'_>, advice: NativeAdvice) -> Words {
    let InactiveSlot { slot: r, kept, logical, capped, cap_known, can_cap, .. } = *slot;
    let mut words = Words {
        title: if logical {
            t!("check.replica_lag.title.logical_slot", name = &r.name, kept = format::bytes(kept))
        } else {
            t!("check.replica_lag.title.physical_slot", name = &r.name, kept = format::bytes(kept))
        },
        ..Words::default()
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

    let sql = advice.inspect_slot.map(|sql| culprit_model::SuggestedSql::advice(sql(&r.name)));
    let fix =
        if logical { t!("check.replica_lag.fix.logical_slot") } else { t!("check.replica_lag.fix.physical_slot") };
    words.fix = Some(Fix { summary: fix, sql, cost: None });

    words.impact_label = t!("check.replica_lag.impact.wal_kept", kept = format::bytes(kept));

    words.verify = vec![if logical {
        t!("check.replica_lag.verify.logical_slot")
    } else {
        t!("check.replica_lag.verify.physical_slot")
    }];
    words
}

fn lost_slot_words(slot: &Replica, advice: NativeAdvice) -> Words {
    let mut words = Words { title: t!("check.replica_lag.title.lost_slot", name = &slot.name), ..Words::default() };
    words.summary = t!("check.replica_lag.summary.lost_slot");
    words.impact_label = t!("check.replica_lag.impact.lost_slot");

    words.fix = Some(Fix {
        summary: t!("check.replica_lag.fix.lost_slot"),
        sql: advice.inspect_slot.map(|sql| culprit_model::SuggestedSql::advice(sql(&slot.name))),
        cost: None,
    });
    words.verify = vec![t!("check.replica_lag.verify.lost_slot")];

    words
}

#[cfg(test)]
mod tests;
