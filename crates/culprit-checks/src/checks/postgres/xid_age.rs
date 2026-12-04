//! The `xid-age` check: Transaction ID age approaching the point where PostgreSQL stops accepting writes to protect data.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words, evidence::Requirement,
};

use crate::checks::config::kit;
use crate::checks::maintenance::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::{EngineAccess, OpenTransaction, TableStat};
use culprit_model::t;

pub fn xid_age_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.xid_age.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_core::engine_ids::POSTGRES],
        requires: vec![Capability::TableStats],
        description: t!("check.xid_age.info.description"),
    }
}

check!(
    XidAgeCheck: xid_age_info,
    decide = xid_ages, policy = admitted,
    render = xid_age_finding,
    case<'s> = (EngineAccess, XidAge<'s>),
    evidence = &[Evidence::Tables(crate::evidence::TableMeasure::Xid)],
);

pub(super) const WRAPAROUND: f64 = 2_000_000_000.0;

/// The database's oldest unfrozen transaction ID, old enough that freezing is falling behind.
#[derive(Clone)]
pub struct XidAge<'s> {
    /// Its age: the database's, else its oldest table's.
    age: f64,
    /// autovacuum_freeze_max_age, when the age is past it: autovacuum should be freezing and isn't keeping up.
    past_freeze_max: Option<f64>,
    /// The cleanup holder this scan observed: VACUUM can't freeze row versions newer than its horizon.
    holders: Vec<OpenTransaction>,
    /// The table with the oldest transaction ID, to freeze first.
    oldest: Option<&'s TableStat>,
    severity: Severity,
    score: f64,
}

fn xid_ages(snapshot: &Snapshot, access: EngineAccess) -> Vec<(EngineAccess, XidAge<'_>)> {
    if access.id() != culprit_core::engine_ids::POSTGRES {
        return Vec::new();
    }
    decide(snapshot).into_iter().map(|case| (access, case)).collect()
}

fn decide(snapshot: &Snapshot) -> Vec<XidAge<'_>> {
    let db_age = snapshot.setting("datfrozenxid_age").and_then(|s| s.value.parse::<f64>().ok());
    let oldest = snapshot
        .tables
        .iter()
        .filter(|t| t.xid_age.is_some())
        .max_by(|a, b| a.xid_age.unwrap_or(0.0).total_cmp(&b.xid_age.unwrap_or(0.0)));
    let age = db_age.or(oldest.and_then(|t| t.xid_age)).unwrap_or(0.0);
    // Autovacuum starts freezing a table on its own once its age passes autovacuum_freeze_max_age (200M by default,
    // and often raised on big databases): an age a little past it is freezing in progress. Twice it, or 500M when the
    // setting is unknown or low, means freezing is falling behind; never later than 1.2B, with 2B the hard stop.
    let freeze_max = snapshot.setting("autovacuum_freeze_max_age").and_then(|s| s.value.trim().parse::<f64>().ok());
    let threshold = freeze_max.map_or(500_000_000.0, |m| (m * 2.0).max(500_000_000.0)).min(1_200_000_000.0);
    if age < threshold {
        return Vec::new();
    }
    let holders = data_cleanup_holders(snapshot);
    vec![XidAge {
        age,
        past_freeze_max: freeze_max.filter(|m| age >= *m),
        holders,
        oldest,
        severity: if age >= 1_200_000_000.0 { Severity::High } else { Severity::Medium },
        score: if age >= 1_500_000_000.0 {
            95.0
        } else if age >= 1_200_000_000.0 {
            70.0
        } else {
            35.0
        },
    }]
}

fn xid_age_finding(snapshot: &Snapshot, (access, case): (EngineAccess, XidAge<'_>)) -> Finding {
    let words = words(&case, |schema, table| qualified_in(access.profile().dialect(), schema, table));
    let verdict = verdict(&case);
    kit::legacy("xid-age", evidence(case, &snapshot.server.database), verdict, words)
}

fn evidence<'a>(case: XidAge<'a>, database: &str) -> Decision<XidAge<'a>> {
    let mut metrics = vec![
        kit::numeric(culprit_core::key!("check.xid_age.metric.age"), case.age, Unit::Count),
        kit::numeric(
            culprit_core::key!("check.xid_age.metric.remaining"),
            (WRAPAROUND - case.age).max(0.0),
            Unit::Count,
        ),
    ];
    metrics.extend(
        case.oldest.map(|table| kit::text(culprit_core::key!("check.xid_age.metric.oldest_table"), table.qualified())),
    );
    if !case.holders.is_empty() {
        // Identity is carried in the holder rows. Its display value is produced by words.
        metrics.push(kit::text(culprit_core::key!("check.xid_age.metric.holder"), ""));
    }
    let score = case.score;
    let mut decision = kit::decision(case, database, subject(SubjectKind::Database, database));
    decision.evidence.impact.score = ScoreBasis::Explicit(score);
    decision.evidence.metrics = metrics;
    decision
}

fn verdict(case: &XidAge<'_>) -> Verdict {
    Verdict {
        category: Category::Maintenance,
        severity: case.severity,
        confidence: Confidence::High,
        actionability: Default::default(),
    }
}

fn words(xid: &XidAge<'_>, qualified: impl Fn(&str, &str) -> String) -> Words {
    let age = xid.age;
    let remaining = (WRAPAROUND - age).max(0.0);
    let mut words = Words::default();
    let holder = (!xid.holders.is_empty()).then(|| cleanup_holders_phrase(&xid.holders));
    words.title = t!("check.xid_age.title", share = format::percent(age / WRAPAROUND));
    let mut summary = vec![t!("check.xid_age.summary.age", age = format::count(age))];
    if let Some(m) = xid.past_freeze_max {
        summary.push(t!(
            "check.xid_age.summary.freeze_max",
            freeze_max = format::count(m),
            times = format!("{:.1}", age / m.max(1.0))
        ));
    }
    if let Some(holder) = &holder {
        summary.push(t!("check.xid_age.summary.holder", holder = holder));
    }
    summary.push(t!("check.xid_age.summary.wraparound", remaining = format::count(remaining)));
    words.summary = summary.join(" ");
    words.impact_label = t!("check.xid_age.impact", remaining = format::count(remaining));
    words.metric_labels = vec![t!("check.xid_age.metric.age"), t!("check.xid_age.metric.remaining")];
    if xid.oldest.is_some() {
        words.metric_labels.push(t!("check.xid_age.metric.oldest_table"));
    }
    if let Some(holder) = holder {
        words.metric_texts = vec![None; words.metric_labels.len()];
        words.metric_labels.push(t!("check.xid_age.metric.holder"));
        words.metric_texts.push(Some(holder));
    }
    words.fix = Some(Fix {
        summary: t!("check.xid_age.fix"),
        sql: Some(match xid.oldest {
            Some(t) => format!("VACUUM (FREEZE, VERBOSE) {};", qualified(&t.schema, &t.name)),
            None => "VACUUM (FREEZE, VERBOSE);".into(),
        }),
        cost: Some(t!("check.xid_age.fix_cost")),
    });
    words
}

pub struct XidAgeDiagnosis<'a>(kit::Bound<Vec<XidAge<'a>>>);

impl<'a> XidAgeDiagnosis<'a> {
    pub fn from_snapshot(snapshot: &'a Snapshot, access: EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_core::engine_ids::POSTGRES)?;
        kit::Bound::from_snapshot(snapshot, decide(snapshot)).map(Self)
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("xid-age", Category::Maintenance, kit::POSTGRES);
    declaration.capabilities = &[Capability::TableStats];
    declaration.requires =
        &[Requirement::Observed(|scan| scan.base().fields().tables.iter().any(|table| table.xid_age.is_some()))];
    declaration
});

impl<'a> Diagnosis for XidAgeDiagnosis<'a> {
    type Case<'s> = XidAge<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<XidAge<'a>>>> {
        Ok(self.0.read(scan)?.iter().cloned().map(|case| evidence(case, &scan.server().database)).collect())
    }

    fn verdict(&self, case: &XidAge<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &XidAge<'_>) -> Words {
        words(case, |schema, table| wording.qualified_name(&[schema, table]))
    }
}

culprit_check_kit::diagnose!(XidAgeDiagnosis<'_>);
