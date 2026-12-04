use crate::checks::config::kit;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use std::sync::LazyLock;

use crate::checks::signals::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::operations::CounterReading;
use culprit_model::finding::Actionability;
use culprit_model::t;

fn has_wal_size(s: &Snapshot) -> bool {
    culprit_core::facts::sqlite::file_health(s).is_some_and(|w| w.wal_bytes.is_some())
}

pub fn sqlite_wal_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.sqlite_wal.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_core::engine_ids::SQLITE],
        requires: vec![],
        description: t!("check.sqlite_wal.info.description"),
    }
}

check!(
    SqliteWalCheck: sqlite_wal_info,
    decide = large_wal,
    render = sqlite_wal_finding,
    case<'s> = LargeWal<'s>,
    evidence = &[Evidence::ObservedFn(has_wal_size, &[culprit_core::source_id::WAL_FILE])],
);

/// A WAL file of 64 MB or more, or one that grew 16 MB or more since an earlier scan.
pub struct LargeWal<'s> {
    bytes: f64,
    /// The earlier comparable size, and how much the file changed since.
    before: Option<(&'s CounterReading, f64)>,
}

fn large_wal(s: &Snapshot) -> Vec<LargeWal<'_>> {
    let Some(file) = culprit_core::facts::sqlite::file_health(s) else { return vec![] };
    large_wal_from(file.wal_bytes, file.before.as_ref(), s.taken_at.as_str())
}

fn large_wal_from<'s>(bytes: Option<f64>, before: Option<&'s CounterReading>, taken_at: &str) -> Vec<LargeWal<'s>> {
    let Some(bytes) = bytes.filter(|b| b.is_finite() && *b >= 0.0) else { return vec![] };
    let before =
        before.filter(|b| parse_epoch_seconds(&b.at).zip(parse_epoch_seconds(taken_at)).is_some_and(|(a, b)| a < b));
    let growth = before.map(|p| bytes - p.count);
    if bytes < 64.0 * 1024.0 * 1024.0 && growth.is_none_or(|g| g < 16.0 * 1024.0 * 1024.0) {
        return vec![];
    }
    vec![LargeWal { bytes, before: before.map(|p| (p, bytes - p.count)) }]
}

fn sqlite_wal_finding(s: &Snapshot, wal: LargeWal<'_>) -> Finding {
    let decision = wal_decision(&s.server.database, wal);
    let words = words(&decision.case);
    kit::legacy("sqlite-wal", decision, VERDICT, words)
}

const VERDICT: Verdict = Verdict {
    severity: Severity::Low,
    confidence: Confidence::High,
    actionability: Actionability::Information,
    category: Category::Maintenance,
};

fn wal_decision<'s>(database: &str, wal: LargeWal<'s>) -> Decision<LargeWal<'s>> {
    let mut decision = kit::decision(wal, database, subject(SubjectKind::Database, database));
    decision.evidence.metrics.push(kit::numeric("check.sqlite_wal.metric.length", decision.case.bytes, Unit::Bytes));
    decision
}

fn words(wal: &LargeWal<'_>) -> Words {
    Words {
        title: t!("check.sqlite_wal.title", size = format::bytes(wal.bytes)),
        summary: [
            t!("check.sqlite_wal.summary.read"),
            match wal.before {
                Some((p, growth)) if growth < 0.0 => {
                    t!("check.sqlite_wal.summary.shrank", size = format::bytes(growth.abs()), at = &p.at)
                }
                Some((p, growth)) => {
                    t!("check.sqlite_wal.summary.grew", size = format::bytes(growth.abs()), at = &p.at)
                }
                None => t!("check.sqlite_wal.summary.no_earlier"),
            },
            t!("check.sqlite_wal.summary.not_established"),
        ]
        .join(" "),
        impact_label: t!("check.sqlite_wal.impact"),
        metric_labels: vec![t!("check.sqlite_wal.metric.length")],
        fix: Some(Fix { summary: t!("check.sqlite_wal.fix"), sql: None, cost: None }),
        verify: vec![t!("check.sqlite_wal.verify")],
        ..Words::default()
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("sqlite-wal", Category::Maintenance, kit::SQLITE);
    declaration.requires = &[Requirement::Source(culprit_core::source_id::WAL_FILE)];
    declaration.dashboard_slot = Some(culprit_model::finding::DashboardSignalSlot::OperationalHealth);
    declaration
});

struct WalEvidence<'a> {
    bytes: Option<f64>,
    before: Option<&'a CounterReading>,
}

pub struct SqliteWalDiagnosis<'a>(kit::Bound<WalEvidence<'a>>);

impl<'a> SqliteWalDiagnosis<'a> {
    pub fn from_snapshot(source: &'a Snapshot, access: culprit_core::EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&source.server.engine)?;
        access.require_owner(culprit_core::engine_ids::SQLITE)?;
        let file = culprit_core::facts::sqlite::file_health(source);
        let evidence = WalEvidence {
            bytes: file.and_then(|file| file.wal_bytes),
            before: file.and_then(|file| file.before.as_ref()),
        };
        Ok(Self(kit::Bound::from_snapshot(source, evidence)?))
    }
}

impl<'a> Diagnosis for SqliteWalDiagnosis<'a> {
    type Case<'s> = LargeWal<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        let evidence = self.0.read(scan)?;
        Ok(large_wal_from(evidence.bytes, evidence.before, scan.taken_at().as_str())
            .into_iter()
            .map(|case| wal_decision(&scan.server().database, case))
            .collect())
    }

    fn verdict(&self, _case: &Self::Case<'_>) -> Verdict {
        VERDICT
    }

    fn word(&self, _wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(SqliteWalDiagnosis<'_>);
