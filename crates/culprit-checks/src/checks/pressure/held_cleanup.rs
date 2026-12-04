//! The `held-cleanup` check: The transaction that holds this database's cleanup back: one with uncommitted changes or row versions here (SQL Server), the oldest snapshot, replication slot or prepared transaction behind VACUUM's horizon (PostgreSQL), or the oldest read view behind InnoDB's purge (MySQL).

use super::kit::ScanEvidence;
use super::*;
use crate::evidence::Requirement as Evidence;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, GradedSignal, Scan, Verdict, Wording,
    Words, evidence::Requirement,
};
use culprit_core::telemetry::{CleanupHorizon, RetentionSnapshot};
use culprit_model::{
    CheckId, Engine, MetricKey, Result, ServerInfo,
    finding::{Actionability, DashboardSignalSlot, FindingRole},
    resources::Pressure as PortablePressure,
};
use std::sync::LazyLock;

const ID: &str = "held-cleanup";
const OLDEST_TRANSACTION: &str = "oldest-transaction";
const OPEN: &str = key!("check.held_cleanup.metric.open");
const VERSIONS: &str = key!("check.held_cleanup.metric.version_store");
const BEHIND: &str = key!("check.held_cleanup.metric.behind");

pub(super) static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Maintenance);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().operational_signals);
    // A selected holder does not establish that the holder population was fully measured.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration.dashboard_slot = Some(DashboardSignalSlot::HeldCleanup);
    declaration.refine_role = Some(FindingRole::HeldCleanup);
    declaration.graded_signal =
        Some(GradedSignal { key: MetricKey::parse(OLDEST_TRANSACTION).expect("a valid signal key") });
    declaration
});

use culprit_core::{CleanupEvidence, OpenTransaction};

pub fn held_cleanup_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.held_cleanup.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.held_cleanup.info.description"),
    }
}

check!(
    HeldCleanupCheck: held_cleanup_info, select = roster,
    decide = held_cleanups, policy = admitted,
    render = held_cleanup_finding,
    case<'s> = HeldCleanup,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

/// The held-cleanup findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn held_cleanup(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &HeldCleanupCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// Transaction distance that raises a replication slot's cleanup finding to High.
const SLOT_FAR_BEHIND: f64 = 100_000_000.0;

/// What holds this database's cleanup back, long enough (or, on SQL Server, holding enough) to matter.
pub struct HeldCleanup {
    engine: Engine,
    database: String,
    held: OpenTransaction,
    holding: Holding,
    /// Transactions started since its snapshot (PostgreSQL), or how far behind a slot holds the horizon.
    behind: f64,
    /// The program it comes from, when the server says.
    program: Option<String>,
    severity: Severity,
    confidence: Confidence,
    retention: Option<NativeRetention>,
}
#[derive(Clone)]
struct NativeRetention {
    key: String,
    horizon: CleanupHorizon,
    complete: bool,
    tied: u32,
}

/// What the transaction holds, as its engine keeps it.
enum Holding {
    /// A SQL Server session's open transaction.
    Versioned {
        /// What this database's version store holds while it stays open.
        version_store: Option<f64>,
        /// It reads or makes row versions.
        snapshot_reader: bool,
        /// It changed data here and hasn't committed.
        wrote: bool,
    },
    /// A replication slot holding VACUUM's horizon (or, `catalog_only`, only system-catalog cleanup).
    Slot { catalog_only: bool, inactive: bool },
    /// A prepared transaction waiting to be committed or rolled back, and what prepared it.
    Prepared { by: Option<String> },
    /// A session's open transaction, `idle` when the application left it open doing nothing.
    Snapshot { idle: bool },
    /// An InnoDB transaction, with the whole server's undo history and the database it runs in when not this one.
    SharedUndo { history: Option<f64>, other_database: Option<String> },
    /// A transaction holding the file's lock.
    FileLock,
}

pub(crate) struct HeldCleanupDiagnosis<'a> {
    pub retention: Option<&'a ScanEvidence<RetentionSnapshot>>,
}

impl Diagnosis for HeldCleanupDiagnosis<'_> {
    type Case<'s> = HeldCleanup;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let retention = self.retention.map(|evidence| evidence.open(scan)).transpose()?;
        if let Some(retention) = retention {
            culprit_model::OwnerVisitor::walk(retention, &mut |id| id == &scan.engine().id())
                .map_err(|_| culprit_model::EngineRefusal::InvalidSource)?;
        }
        Ok(cases(scan.server(), scan.engine(), scan.base().fields().pressure.as_ref(), retention)
            .into_iter()
            .map(decision)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, case.engine)
    }
}

culprit_check_kit::diagnose!(HeldCleanupDiagnosis<'_>);

fn held_cleanups(snapshot: &Snapshot, access: EngineAccess) -> Vec<HeldCleanup> {
    let Some(pressure) = pressure(snapshot) else { return Vec::new() };
    let engine = access.resolved().expect("check access is admitted");
    cases(&snapshot.server, engine, Some(&pressure.base), pressure.retention.as_ref())
}

fn cases(
    server: &ServerInfo,
    engine: Engine,
    pressure: Option<&PortablePressure>,
    retention: Option<&RetentionSnapshot>,
) -> Vec<HeldCleanup> {
    let Some(pressure) = pressure else { return Vec::new() };
    let semantics = engine.spec().cleanup_evidence();
    if semantics == CleanupEvidence::TransactionHorizons {
        let Some(retention) = retention.filter(|retention| retention.is_valid()) else {
            return Vec::new();
        };
        let mut cases = Vec::new();
        for horizon in [CleanupHorizon::Data, CleanupHorizon::Catalog] {
            let complete = retention.is_horizon_complete(horizon);
            let oldest = retention.oldest_observed(horizon);
            let tied = oldest.len() as u32;
            for observation in oldest {
                if observation.holder != CleanupHolder::ReplicationSlot && observation.age_seconds.is_none() {
                    continue;
                }
                // A data horizon also protects catalogs; the same observation and distance needs one finding.
                if horizon == CleanupHorizon::Catalog
                    && observation.transactions_behind(CleanupHorizon::Data)
                        == observation.transactions_behind(CleanupHorizon::Catalog)
                {
                    continue;
                }
                let program = observation
                    .client
                    .as_ref()
                    .and_then(|client| client.application.as_deref().or(client.user.as_deref()));
                let Ok(key) = observation.key() else { continue };
                let native = NativeRetention { key, horizon, complete, tied };
                if let Some(case) =
                    decide_holder(server, engine, pressure, observation.display(horizon), program, Some(native))
                {
                    cases.push(case);
                }
            }
        }
        return cases;
    }
    pressure
        .oldest_transaction
        .as_ref()
        .and_then(|transaction| {
            decide_holder(server, engine, pressure, transaction.clone(), transaction.program.as_deref(), None)
        })
        .into_iter()
        .collect()
}

fn decide_holder(
    server: &ServerInfo,
    engine: Engine,
    pressure: &PortablePressure,
    t: OpenTransaction,
    program: Option<&str>,
    retention: Option<NativeRetention>,
) -> Option<HeldCleanup> {
    let semantics = engine.spec().cleanup_evidence();
    // Collectors report only what holds this database's cleanup, and say what it is.
    let slot = t.holder == CleanupHolder::ReplicationSlot;
    let held_gb = t.held_bytes.unwrap_or(0.0) / 1024.0 / 1024.0 / 1024.0;
    let behind = t.xid_age.unwrap_or(0.0);
    // How long it has been open is what tells a forgotten transaction from a busy one; a slot has no start time, so
    // it is how far behind it holds the horizon.
    let old = if slot {
        behind >= culprit_core::telemetry::CLEANUP_SLOT_ATTENTION_XIDS as f64
    } else {
        t.seconds >= culprit_core::telemetry::CLEANUP_ATTENTION_AGE_SECONDS as f64
    };
    let big = semantics == CleanupEvidence::LoggedAndVersionedTransactions && held_gb >= 1.0 && t.seconds >= 300.0;
    if !old && !big {
        return None;
    }
    let holding = match (semantics, t.holder) {
        (CleanupEvidence::Unavailable, _) => return None,
        (CleanupEvidence::LoggedAndVersionedTransactions, _) => Holding::Versioned {
            version_store: t.held_bytes.filter(|b| *b > 0.0),
            snapshot_reader: t.held_bytes.is_some_and(|b| b > 0.0) || t.activity == TransactionActivity::Snapshot,
            wrote: t.wrote == Some(true),
        },
        (CleanupEvidence::TransactionHorizons, CleanupHolder::ReplicationSlot) => {
            Holding::Slot { catalog_only: t.catalog_only, inactive: t.activity == TransactionActivity::SlotInactive }
        }
        (CleanupEvidence::TransactionHorizons, CleanupHolder::PreparedTransaction) => {
            Holding::Prepared { by: program.map(str::to_owned) }
        }
        (CleanupEvidence::TransactionHorizons, CleanupHolder::Session) => {
            Holding::Snapshot { idle: t.activity == TransactionActivity::IdleInTransaction }
        }
        (CleanupEvidence::SharedUndoReadViews, _) => Holding::SharedUndo {
            history: pressure.signal("history-length").map(|signal| signal.value).filter(|h| *h > 0.0),
            other_database: t.database.as_ref().filter(|d| !d.eq_ignore_ascii_case(&server.database)).cloned(),
        },
        (CleanupEvidence::FileLock, _) => Holding::FileLock,
    };
    let severity = if t.seconds >= 3.0 * 3600.0 || held_gb >= 10.0 || (slot && behind >= SLOT_FAR_BEHIND) {
        Severity::High
    } else {
        Severity::Medium
    };
    Some(HeldCleanup {
        engine,
        database: server.database.clone(),
        held: t,
        holding,
        behind,
        program: program.filter(|p| !p.is_empty()).map(str::to_owned),
        severity,
        confidence: if semantics == CleanupEvidence::SharedUndoReadViews
            || retention.as_ref().is_some_and(|native| !native.complete)
        {
            Confidence::Medium
        } else {
            Confidence::High
        },
        retention,
    })
}

fn verdict(case: &HeldCleanup) -> Verdict {
    Verdict {
        severity: case.severity,
        confidence: case.confidence,
        actionability: Actionability::OptionalImprovement,
        category: Category::Maintenance,
    }
}

fn metrics(case: &HeldCleanup) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = Vec::new();
    if case.held.holder != CleanupHolder::ReplicationSlot {
        metrics.push(kit::number(OPEN, case.held.seconds * 1000.0, Unit::Ms));
    }
    if let Some(bytes) = case.held.held_bytes.filter(|bytes| *bytes > 0.0) {
        metrics.push(kit::number(VERSIONS, bytes, Unit::Bytes));
    }
    if case.behind > 0.0 {
        metrics.push(kit::number(BEHIND, case.behind, Unit::Count));
    }
    metrics
}

fn decision(case: HeldCleanup) -> Decision<HeldCleanup> {
    let subject_key = case.retention.as_ref().map_or_else(
        || case.held.session.clone(),
        |native| format!("{}:{}", native.key, if native.horizon == CleanupHorizon::Data { "data" } else { "catalog" }),
    );
    Decision {
        subject_key,
        subject: subject(SubjectKind::Database, &case.database),
        evidence: CheckEvidence { metrics: metrics(&case), ..Default::default() },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(h: &HeldCleanup, engine: Engine) -> Words {
    let t = &h.held;
    let slot = t.holder == CleanupHolder::ReplicationSlot;
    let mut words = Words::default();
    let (session, open, behind) = (&t.session, format::duration(t.seconds * 1000.0), format::count(h.behind));
    words.title = match &h.holding {
        Holding::Versioned { version_store: Some(b), .. } => {
            t!("check.held_cleanup.title.version_store", session = session, open = &open, size = format::bytes(*b))
        }
        Holding::Versioned { wrote: true, .. } => {
            t!("check.held_cleanup.title.uncommitted", session = session, open = &open)
        }
        Holding::Versioned { .. } => t!("check.held_cleanup.title.open", session = session, open = &open),
        Holding::Slot { catalog_only: true, .. } => {
            t!("check.held_cleanup.title.slot_catalog", session = session, behind = &behind)
        }
        Holding::Slot { .. } => t!("check.held_cleanup.title.slot", session = session, behind = &behind),
        Holding::Prepared { .. } => t!("check.held_cleanup.title.prepared", session = session, open = &open),
        Holding::Snapshot { idle: true } => {
            t!("check.held_cleanup.title.session_idle", session = session, open = &open)
        }
        Holding::Snapshot { idle: false } => t!("check.held_cleanup.title.session", session = session, open = &open),
        Holding::SharedUndo { .. } => t!("check.held_cleanup.title.mysql", session = session, open = &open),
        Holding::FileLock => t!("check.held_cleanup.title.sqlite", open = &open),
    };
    let program = h.program.as_deref().map(|p| t!("check.held_cleanup.summary.program", program = p));
    let behind_note = (h.behind > 0.0).then(|| t!("check.held_cleanup.summary.behind", behind = &behind));
    let mut summary = Vec::new();
    match &h.holding {
        Holding::Versioned { snapshot_reader, wrote, .. } => {
            if *snapshot_reader {
                summary.push(t!("check.held_cleanup.summary.version_store"));
            }
            if *wrote {
                summary.push(t!("check.held_cleanup.summary.uncommitted"));
            }
            if summary.is_empty() {
                summary.push(t!("check.held_cleanup.summary.open"));
            }
            summary.extend(program);
            summary.push(t!("check.held_cleanup.summary.short"));
        }
        Holding::Slot { catalog_only: true, .. } => {
            summary.push(t!("check.held_cleanup.summary.slot_catalog", behind = &behind))
        }
        Holding::Slot { inactive, .. } => {
            summary.push(t!("check.held_cleanup.summary.slot"));
            if *inactive {
                summary.push(t!("check.held_cleanup.summary.slot_inactive"));
            }
        }
        Holding::Prepared { by } => {
            summary.push(t!("check.held_cleanup.summary.prepared"));
            summary.extend(behind_note);
            summary.extend(by.as_deref().map(|by| t!("check.held_cleanup.summary.prepared_by", program = by)));
        }
        Holding::Snapshot { idle } => {
            summary.push(t!("check.held_cleanup.summary.session"));
            summary.extend(behind_note);
            if *idle {
                summary.push(t!("check.held_cleanup.summary.idle"));
            }
            summary.extend(program);
        }
        Holding::SharedUndo { history, other_database } => {
            summary.push(t!("check.held_cleanup.summary.mysql"));
            summary.extend(
                history.map(|length| t!("check.held_cleanup.summary.undo_history", length = format::count(length))),
            );
            summary.extend(
                other_database.as_deref().map(|d| t!("check.held_cleanup.summary.other_database", database = d)),
            );
            summary.extend(program);
        }
        Holding::FileLock => {
            summary.push(t!("check.held_cleanup.summary.sqlite"));
            summary.extend(program);
        }
    }
    if let Some(native) = &h.retention {
        if !native.complete {
            summary.push(t!("check.held_cleanup.summary.incomplete"));
        }
        if native.tied > 1 {
            summary.push(t!("check.held_cleanup.summary.tied", count = format::count(native.tied as f64)));
        }
    }
    words.summary = summary.join(" ");
    words.impact_label = if slot {
        t!("check.held_cleanup.impact.behind", behind = &behind)
    } else {
        t!("check.held_cleanup.impact.open", open = &open)
    };
    words.metric_labels = metrics(h)
        .iter()
        .filter_map(|metric| metric.key.as_ref())
        .map(|key| culprit_core::i18n::t(key.as_str(), &[]))
        .collect();
    words.fix = Some(match t.holder {
        CleanupHolder::ReplicationSlot => Fix {
            summary: t!("check.held_cleanup.fix.slot"),
            sql: None,
            cost: Some(t!("check.held_cleanup.fix_cost.slot")),
        },
        CleanupHolder::PreparedTransaction => Fix {
            summary: t!("check.held_cleanup.fix.prepared"),
            sql: h.retention.is_none().then(|| format!("ROLLBACK PREPARED '{}';", t.session.replace('\'', "''"))),
            cost: Some(t!("check.held_cleanup.fix_cost.prepared")),
        },
        CleanupHolder::Session => Fix {
            summary: t!("check.held_cleanup.fix.session"),
            // Native retention observations name a generation, not a safe PID-only termination target.
            sql: h
                .retention
                .is_none()
                .then(|| engine.spec().dialect().end_session(&t.session))
                .flatten()
                .map(|end| format!("-- Ends the session and rolls back its open transaction\n{end}")),
            cost: Some(t!("check.held_cleanup.fix_cost.session")),
        },
    });
    words.verify = vec![if slot { t!("check.held_cleanup.verify.slot") } else { t!("check.held_cleanup.verify.open") }];
    words
}

fn held_cleanup_finding(_: &Snapshot, case: HeldCleanup) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case, case.engine);
    let retention = case.retention.clone();
    let holder = case.held.session.clone();
    let mut finding = kit::legacy(&DECLARATION, decision(case), verdict, words);
    finding.facts.cleanup_holder = Some(holder);
    if let Some(native) = retention {
        finding.facts.cleanup_horizon = Some(native.horizon);
        finding.facts.cleanup_retention_key = Some(native.key);
        finding.facts.cleanup_visibility_complete = Some(native.complete);
        finding.facts.cleanup_tied_holders = Some(native.tied);
    }
    finding
}
