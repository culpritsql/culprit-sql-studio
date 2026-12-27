//! PostgreSQL's transaction age, freeze threshold, and the qualified holder of the data horizon.

use crate::PostgresCheck;
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, MetricEvidence, MetricValue, Scan, ScoreBasis, Verdict,
    Wording, Words,
    evidence::requirements::{Requirement, TableMeasure},
    maintenance::cleanup_holders_phrase,
    outlook::SoonFull,
    severity_score,
};
use culprit_model::catalog::TableStat;
use culprit_model::cause::CauseSubject;
use culprit_model::coverage::sources;
use culprit_model::finding::{Category, Confidence, FindingFacts, Subject, SubjectKind};
use culprit_model::outlook::{Goes, LimitReading};
use culprit_model::resources::OpenTransaction;
use culprit_model::{
    Capability, Fix, MetricKey, Result, Severity, SnapshotBase, Unit, UtcInstant, changes::short_time, format, key, t,
};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        PostgresCheck::XidAge,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Tables(TableMeasure::Xid), Requirement::Source(sources::SETTINGS)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.xid_age.info.title"),
            description: culprit_model::t!("check.xid_age.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration.capabilities = &[Capability::TableStats];
    declaration
});

pub struct XidAgeDiagnosis {
    holders: Contributed<Vec<OpenTransaction>>,
}

impl XidAgeDiagnosis {
    pub fn bind(holders: Contributed<Vec<OpenTransaction>>) -> Self {
        Self { holders }
    }
}

impl Diagnosis for XidAgeDiagnosis {
    type Case<'s> = XidAge<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn limits(&self, scan: &Scan<'_>) -> Result<Vec<LimitReading>> {
        Ok(Ages::of(scan.base()).of_database().map(limit_of).into_iter().collect())
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let holders = scan.contribution(&self.holders)?;
        let ages = Ages::of(scan.base());
        let soon = ages.of_database().and_then(|age| scan.soon_full(&limit_of(age)));
        Ok(decide(scan.base(), &ages, soon, holders)
            .into_iter()
            .map(|case| evidence(case, &scan.server().database))
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(XidAgeDiagnosis);

fn numeric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence { key: Some(MetricKey::parse(key).expect("metric key")), value: MetricValue::Number { value, unit } }
}

fn text(key: &str, value: impl Into<String>) -> MetricEvidence {
    MetricEvidence { key: Some(MetricKey::parse(key).expect("metric key")), value: MetricValue::Text(value.into()) }
}

const WRAPAROUND: f64 = 2_000_000_000.0;
/// VACUUM needs days for a large table, and first somebody has to find what holds it back.
const WARN_DAYS: u16 = 30;

/// PostgreSQL counts transactions and MultiXacts for themselves, and each of them has this much room. The age falls when
/// VACUUM has gone through the oldest table, so it goes up and down as long as VACUUM keeps up.
pub(crate) fn ids_used(limit: &str, age: f64) -> LimitReading {
    LimitReading {
        limit: CauseSubject::Limit { limit: limit.into(), of: None },
        used: age,
        room: WRAPAROUND,
        goes: Goes::UpAndDown,
        warn_days: WARN_DAYS,
    }
}

fn limit_of(age: f64) -> LimitReading {
    ids_used("transaction-ids", age)
}

/// Who has the oldest transaction ID that isn't frozen yet.
struct Ages<'s> {
    database: Option<f64>,
    /// The table to freeze first.
    oldest: Option<&'s TableStat>,
}

impl<'s> Ages<'s> {
    fn of(base: &'s SnapshotBase) -> Self {
        let database = base.setting(crate::settings::DATABASE_FROZEN_XID_AGE);
        let tables = base.fields().tables.iter().filter(|table| table.xid_age.is_some());
        Self {
            database: database.and_then(|setting| setting.value.parse().ok()),
            oldest: tables.max_by(|a, b| a.xid_age.unwrap_or(0.0).total_cmp(&b.xid_age.unwrap_or(0.0))),
        }
    }

    /// The database is as old as its oldest table.
    fn of_database(&self) -> Option<f64> {
        self.database.or_else(|| self.oldest?.xid_age)
    }
}

/// The database's oldest unfrozen transaction ID, old enough that freezing is falling behind.
#[derive(Clone)]
pub struct XidAge<'s> {
    /// Its age: the database's, else its oldest table's.
    age: f64,
    /// When the oldest table had this age, if nobody read the database's.
    of_table_at: Option<&'s UtcInstant>,
    /// autovacuum_freeze_max_age, when the age is past it: autovacuum should be freezing and isn't keeping up.
    past_freeze_max: Option<f64>,
    /// The cleanup holder this scan observed: VACUUM can't freeze row versions newer than its horizon.
    holders: Vec<OpenTransaction>,
    /// The table with the oldest transaction ID, to freeze first.
    oldest: Option<&'s TableStat>,
    severity: Severity,
    score: f64,
    /// The age grows so fast that the IDs run out within weeks.
    soon: Option<SoonFull>,
}

fn decide<'a>(
    base: &'a SnapshotBase,
    ages: &Ages<'a>,
    soon: Option<SoonFull>,
    holders: &[OpenTransaction],
) -> Option<XidAge<'a>> {
    // Autovacuum starts freezing a table on its own once its age passes autovacuum_freeze_max_age (200M by default,
    // and often raised on big databases): an age a little past it is freezing in progress. Twice it, or 500M when the
    // setting is low, means freezing is falling behind; never later than 1.2B, with 2B the hard stop. Where nobody read
    // the setting, 500M may still be on time.
    let freeze_max = base.setting("autovacuum_freeze_max_age").and_then(|s| s.value.trim().parse::<f64>().ok());
    let age = ages.of_database()?;
    let risk = crate::checks::xid_age(age, freeze_max);
    let severity = risk.as_ref().map(|risk| risk.severity).max(soon.as_ref().map(|soon| soon.severity))?;
    Some(XidAge {
        age,
        of_table_at: ages.database.is_none().then_some(&base.fields().taken_at),
        past_freeze_max: risk.and_then(|risk| risk.observed_threshold),
        holders: holders.to_vec(),
        oldest: ages.oldest,
        severity,
        score: if age >= 1_500_000_000.0 {
            95.0
        } else if age >= 1_200_000_000.0 {
            70.0
        } else if severity == Severity::Medium {
            35.0
        } else {
            severity_score(severity)
        },
        soon,
    })
}

fn evidence<'a>(case: XidAge<'a>, database: &str) -> Decision<XidAge<'a>> {
    let mut metrics = vec![
        numeric(key!("check.xid_age.metric.age"), case.age, Unit::Count),
        numeric(key!("check.xid_age.metric.remaining"), (WRAPAROUND - case.age).max(0.0), Unit::Count),
    ];
    metrics.extend(case.oldest.map(|table| text(key!("check.xid_age.metric.oldest_table"), table.qualified())));
    if !case.holders.is_empty() {
        // Identity is carried in the holder rows. Its display value is produced by words.
        metrics.push(text(key!("check.xid_age.metric.holder"), ""));
    }
    let score = case.score;
    let outlook = case.soon.as_ref().map(|soon| soon.outlook.clone());
    let mut decision = Decision {
        case,
        subject_key: database.into(),
        subject: Subject { kind: SubjectKind::Database, name: database.into() },
        evidence: Default::default(),
        facts: FindingFacts { outlook, ..Default::default() },
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
    };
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

fn words(xid: &XidAge<'_>) -> Words {
    let age = xid.age;
    let remaining = (WRAPAROUND - age).max(0.0);
    let holder = (!xid.holders.is_empty()).then(|| cleanup_holders_phrase(&xid.holders));
    let title = match &xid.soon {
        Some(soon) => t!("check.xid_age.title.course", days = soon.days()),
        None => t!("check.xid_age.title", share = format::percent(age / WRAPAROUND)),
    };
    let mut words = Words { title, ..Default::default() };
    let mut summary = vec![match (xid.of_table_at, xid.oldest) {
        (Some(at), Some(table)) => t!(
            "check.xid_age.summary.age_of_table",
            at = short_time(at.as_str()),
            table = table.qualified(),
            age = format::count(age)
        ),
        _ => t!("check.xid_age.summary.age", age = format::count(age)),
    }];
    if let Some(m) = xid.past_freeze_max {
        summary.push(t!(
            "check.xid_age.summary.freeze_max",
            freeze_max = format::count(m),
            times = format::digits(format!("{:.1}", age / m.max(1.0)))
        ));
    }
    if let Some(holder) = &holder {
        summary.push(t!("check.xid_age.summary.holder", holder = holder));
    }
    summary.push(t!("check.xid_age.summary.wraparound", remaining = format::count(remaining)));
    summary.extend(xid.soon.as_ref().map(SoonFull::sentence));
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
        sql: Some(crate::maintenance_advice::freeze(xid.oldest)),
        cost: Some(t!("check.xid_age.fix_cost")),
    });
    words
}

#[cfg(test)]
mod tests;
