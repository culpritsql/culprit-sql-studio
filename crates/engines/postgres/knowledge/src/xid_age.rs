//! PostgreSQL's transaction age, freeze threshold, and the qualified holder of the data horizon.

use crate::PostgresCheck;
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, MetricEvidence, MetricValue, Scan, ScoreBasis, Verdict,
    Wording, Words,
    evidence::requirements::{Requirement, TableMeasure},
    maintenance::cleanup_holders_phrase,
    severity_score,
};
use culprit_model::catalog::TableStat;
use culprit_model::coverage::sources;
use culprit_model::finding::{Category, Confidence, Subject, SubjectKind};
use culprit_model::resources::OpenTransaction;
use culprit_model::{Capability, Fix, MetricKey, Result, Severity, SnapshotBase, Unit, format, key, t};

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

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let holders = scan.contribution(&self.holders)?;
        Ok(decide(scan.base(), holders).into_iter().map(|case| evidence(case, &scan.server().database)).collect())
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

fn decide<'a>(base: &'a SnapshotBase, holders: &[OpenTransaction]) -> Vec<XidAge<'a>> {
    let db_age = base.setting(crate::settings::DATABASE_FROZEN_XID_AGE).and_then(|s| s.value.parse::<f64>().ok());
    let oldest = base
        .fields()
        .tables
        .iter()
        .filter(|t| t.xid_age.is_some())
        .max_by(|a, b| a.xid_age.unwrap_or(0.0).total_cmp(&b.xid_age.unwrap_or(0.0)));
    // Autovacuum starts freezing a table on its own once its age passes autovacuum_freeze_max_age (200M by default,
    // and often raised on big databases): an age a little past it is freezing in progress. Twice it, or 500M when the
    // setting is low, means freezing is falling behind; never later than 1.2B, with 2B the hard stop. Where nobody read
    // the setting, 500M may still be on time.
    let freeze_max = base.setting("autovacuum_freeze_max_age").and_then(|s| s.value.trim().parse::<f64>().ok());
    let Some(risk) = crate::checks::xid_age(db_age, oldest.and_then(|table| table.xid_age), freeze_max) else {
        return Vec::new();
    };
    let age = risk.age;
    vec![XidAge {
        age,
        past_freeze_max: risk.observed_threshold,
        holders: holders.to_vec(),
        oldest,
        severity: risk.severity,
        score: if age >= 1_500_000_000.0 {
            95.0
        } else if age >= 1_200_000_000.0 {
            70.0
        } else if risk.severity == Severity::Medium {
            35.0
        } else {
            severity_score(risk.severity)
        },
    }]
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
    let mut decision = Decision {
        case,
        subject_key: database.into(),
        subject: Subject { kind: SubjectKind::Database, name: database.into() },
        evidence: Default::default(),
        facts: Default::default(),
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
    let mut words =
        Words { title: t!("check.xid_age.title", share = format::percent(age / WRAPAROUND)), ..Default::default() };
    let mut summary = vec![t!("check.xid_age.summary.age", age = format::count(age))];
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
