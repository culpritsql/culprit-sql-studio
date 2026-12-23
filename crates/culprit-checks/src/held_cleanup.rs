//! Interpret cleanup evidence on the holding mechanism declared by the admitted engine.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, GradedSignal, OptInCheck,
    Scan, SignalGradeKind, Verdict, Wording, Words,
    evidence::requirements::Requirement,
    maintenance::{CleanupWords, RetainedCleanup},
    workload_finding::number,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, DashboardSignalSlot, FindingFacts, FindingRole, Subject, SubjectKind,
};
use culprit_model::resources::{
    CLEANUP_ATTENTION_AGE_SECONDS, CLEANUP_SLOT_ATTENTION_XIDS, CleanupHolder, CleanupHorizon, OpenTransaction,
    Pressure as PortablePressure, TransactionActivity,
};
use culprit_model::{
    CheckId, CleanupEvidence, ClientName, Engine, EngineRefusal, Fix, MetricKey, Result, ServerInfo, Severity, Unit,
    format, key, t,
};
use std::sync::LazyLock;

const OLDEST_TRANSACTION: &str = "oldest-transaction";
const OPEN: &str = key!("check.held_cleanup.metric.open");
const VERSIONS: &str = key!("check.held_cleanup.metric.version_store");
const BEHIND: &str = key!("check.held_cleanup.metric.behind");

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("held-cleanup").expect("declared check ID"),
        Category::Maintenance,
        &[Requirement::Pressure { signal: None, timed_files: false, complete: false }],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.held_cleanup.info.title"),
            description: culprit_model::t!("check.held_cleanup.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn(OptInCheck::HeldCleanup);
    // A selected holder does not establish that the holder population was fully measured.
    declaration.dashboard_slot = Some(DashboardSignalSlot::HeldCleanup);
    declaration.refine_role = Some(FindingRole::HeldCleanup);
    declaration.graded_signal =
        Some(GradedSignal { key: MetricKey::parse(OLDEST_TRANSACTION).expect("a valid signal key") });
    declaration.signal_grade_kind = SignalGradeKind::CleanupHolder;
    declaration
});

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
    program: Option<ClientName>,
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

pub struct HeldCleanupDiagnosis {
    evidence: Contributed<Vec<RetainedCleanup>>,
    words: Option<CleanupWords>,
}

impl HeldCleanupDiagnosis {
    pub fn bind(evidence: Contributed<Vec<RetainedCleanup>>, words: Option<CleanupWords>) -> Self {
        Self { evidence, words }
    }
}

impl Diagnosis for HeldCleanupDiagnosis {
    type Case<'s> = HeldCleanup;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let retained = scan.contribution(&self.evidence)?;
        let Some(pressure) = &scan.base().fields().pressure else { return Ok(Vec::new()) };
        let engine = scan.engine();
        let server = scan.server();
        let semantics = engine.spec().cleanup_evidence();
        if self.words.is_none() && matches!(semantics, CleanupEvidence::SharedUndoReadViews | CleanupEvidence::FileLock)
        {
            return Ok(Vec::new());
        }
        let cases = if semantics == CleanupEvidence::TransactionHorizons {
            retained
                .iter()
                .filter_map(|row| {
                    decide_holder(
                        server,
                        engine,
                        pressure,
                        row.holder.clone(),
                        row.program.as_deref(),
                        Some(NativeRetention {
                            key: row.key.clone(),
                            horizon: row.horizon,
                            complete: row.complete,
                            tied: row.tied,
                        }),
                    )
                })
                .collect::<Vec<_>>()
        } else {
            if !retained.is_empty() {
                return Err(EngineRefusal::InvalidSource.into());
            }
            pressure
                .oldest_transaction
                .as_ref()
                .and_then(|row| decide_holder(server, engine, pressure, row.clone(), row.program.as_deref(), None))
                .into_iter()
                .collect()
        };
        Ok(cases.into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &HeldCleanup) -> Verdict {
        verdict(case)
    }
    fn word(&self, _: &Wording<'_>, case: &HeldCleanup) -> Words {
        words(case, self.words)
    }
}
culprit_check_kit::diagnose!(HeldCleanupDiagnosis);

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
        behind >= CLEANUP_SLOT_ATTENTION_XIDS as f64
    } else {
        t.seconds >= CLEANUP_ATTENTION_AGE_SECONDS as f64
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
            history: pressure
                .signal(&MetricKey::from_static("history-length"))
                .map(|signal| signal.value)
                .filter(|h| *h > 0.0),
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
        program: program.filter(|p| !p.is_empty()).map(ClientName::from),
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
        metrics.push(number(OPEN, case.held.seconds * 1000.0, Unit::Ms));
    }
    if let Some(bytes) = case.held.held_bytes.filter(|bytes| *bytes > 0.0) {
        metrics.push(number(VERSIONS, bytes, Unit::Bytes));
    }
    if case.behind > 0.0 {
        metrics.push(number(BEHIND, case.behind, Unit::Count));
    }
    metrics
}

fn decision(case: HeldCleanup) -> Decision<HeldCleanup> {
    let subject_key = case.retention.as_ref().map_or_else(
        || case.held.session.clone(),
        |native| format!("{}:{}", native.key, if native.horizon == CleanupHorizon::Data { "data" } else { "catalog" }),
    );
    let retention = case.retention.as_ref();
    let facts = FindingFacts {
        cleanup_holder: Some(case.held.session.clone()),
        cleanup_horizon: retention.map(|retention| retention.horizon),
        cleanup_retention_key: retention.map(|retention| retention.key.clone()),
        cleanup_visibility_complete: retention.map(|retention| retention.complete),
        cleanup_tied_holders: retention.map(|retention| retention.tied),
        ..Default::default()
    };
    Decision {
        subject_key,
        subject: Subject { kind: SubjectKind::Database, name: case.database.clone() },
        evidence: CheckEvidence { metrics: metrics(&case), ..Default::default() },
        facts,
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

/// A native retention sample identifies a generation, never a PID-only target.
fn cleanup_sql(h: &HeldCleanup) -> Option<culprit_model::SuggestedSql> {
    use culprit_model::{AdviceLiteralStyle, AdviceSql, SuggestedSql};
    if h.retention.is_some() {
        return None;
    }
    let dialect = h.engine.spec().dialect();
    let syntax = dialect.advice_syntax()?;
    let session = &h.held.session;
    let sql = match h.held.holder {
        CleanupHolder::ReplicationSlot => return None,
        CleanupHolder::PreparedTransaction => {
            let mut statement = AdviceSql::builder();
            statement
                .fragment(syntax.rollback_prepared?)
                .value(session, AdviceLiteralStyle::String)
                .fragment(syntax.semicolon);
            statement.build()
        }
        CleanupHolder::Session => {
            AdviceSql::from_fragment(syntax.end_session_note?).concat(dialect.end_session_advice(session)?)
        }
    };
    Some(SuggestedSql::advice(sql))
}

fn words(h: &HeldCleanup, wording: Option<CleanupWords>) -> Words {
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
        Holding::SharedUndo { .. } => wording.map_or_else(String::new, |words| (words.title)(session, &open)),
        Holding::FileLock => wording.map_or_else(String::new, |words| (words.title)(session, &open)),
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
            summary.extend(wording.map(|words| (words.summary)()));
            summary.extend(
                history.map(|length| t!("check.held_cleanup.summary.undo_history", length = format::count(length))),
            );
            summary.extend(
                other_database.as_deref().map(|d| t!("check.held_cleanup.summary.other_database", database = d)),
            );
            summary.extend(program);
        }
        Holding::FileLock => {
            summary.extend(wording.map(|words| (words.summary)()));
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
        .map(|key| culprit_model::i18n::t(key.as_str(), &[]))
        .collect();
    words.fix = Some(match t.holder {
        CleanupHolder::ReplicationSlot => Fix {
            summary: t!("check.held_cleanup.fix.slot"),
            sql: None,
            cost: Some(t!("check.held_cleanup.fix_cost.slot")),
        },
        CleanupHolder::PreparedTransaction => Fix {
            summary: t!("check.held_cleanup.fix.prepared"),
            sql: cleanup_sql(h),
            cost: Some(t!("check.held_cleanup.fix_cost.prepared")),
        },
        CleanupHolder::Session => Fix {
            summary: t!("check.held_cleanup.fix.session"),
            sql: cleanup_sql(h),
            cost: Some(t!("check.held_cleanup.fix_cost.session")),
        },
    });
    words.verify = vec![if slot { t!("check.held_cleanup.verify.slot") } else { t!("check.held_cleanup.verify.open") }];
    words
}

#[cfg(test)]
mod tests;
