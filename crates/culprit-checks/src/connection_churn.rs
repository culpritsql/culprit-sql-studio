//! Interpret admitted connection outcomes using the issuing engine's measured scope and churn policy.

use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue,
    Scan, SharedCheck, Verdict, Wording, Words,
    connection_churn::{AcceptedConnections, ConnectionChurnRule, ConnectionEvidence},
    evidence::requirements::Requirement,
};
use culprit_model::finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind};
use culprit_model::resources::{ConnectionOutcomeRate, signal_id};
use culprit_model::{MeasurementScope, MetricKey, Result, Severity, Unit, format, key, t};

const RATE: &str = key!("check.connection_churn.metric.rate");

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::ConnectionChurn,
        Category::Configuration,
        culprit_check_kit::who::CONNECTIONS,
        &[Requirement::Pressure { signal: None, timed_files: false, complete: false }],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.connection_churn.info.title"),
            description: culprit_model::t!("check.connection_churn.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.dashboard_slot = Some(DashboardSignalSlot::ConnectionChurn);
    declaration
});

pub struct ConnectionChurnDiagnosis {
    /// An owner-qualified period, including a represented read without a usable rate.
    period: Option<Contributed<Option<ConnectionOutcomeRate>>>,
}

impl ConnectionChurnDiagnosis {
    pub fn bind(period: Option<Contributed<Option<ConnectionOutcomeRate>>>) -> Self {
        Self { period }
    }
}

impl Diagnosis for ConnectionChurnDiagnosis {
    type Case<'s> = ConnectionChurn<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let period = self.period.as_ref().map(|period| scan.contribution(period).cloned()).transpose()?;
        let (Some(rule), Some(pressure)) = (scan.policy().and_then(|policy| policy.connection_churn), &fields.pressure)
        else {
            return Ok(Vec::new());
        };
        let evidence =
            ConnectionEvidence { pressure, settings: &fields.settings, native_period: matches!(period, Some(Some(_))) };
        Ok(churn_case(scan, rule, evidence, period).into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, wording)
    }
}

culprit_check_kit::diagnose!(ConnectionChurnDiagnosis);

/// New connections a second since the server started, above the engine's bar, and what the engine says about them.
pub struct ConnectionChurn<'s> {
    database: String,
    product_label: &'static str,
    rule: &'static ConnectionChurnRule,
    evidence: ConnectionEvidence<'s>,
    rate: f64,
    /// How long these connections were counted.
    hours: f64,
    native_period: Option<ConnectionOutcomeRate>,
    /// A count of the whole server's connections: said, but not graded on this database.
    shared: bool,
    severity: Severity,
}

fn churn_case<'s>(
    scan: &Scan<'s>,
    rule: &'static ConnectionChurnRule,
    evidence: ConnectionEvidence<'s>,
    period: Option<Option<ConnectionOutcomeRate>>,
) -> Option<ConnectionChurn<'s>> {
    let (server, engine) = (scan.server(), scan.engine());
    let (rate, hours, native_period) = if let Some(native) = period {
        let rate = native?;
        (rate.per_second, rate.seconds / 3600.0, Some(rate))
    } else {
        let opened = evidence.pressure.signal(&MetricKey::from_static(signal_id::NEW_CONNECTIONS))?;
        let hours = opened.hours_at_most(scan.base().fields().taken_at.as_str()).filter(|hours| *hours >= 1.0)?;
        (opened.value, hours, None)
    };
    let profile = engine.spec();
    let policy = profile.server_policy(server).ok()?;
    let limit = (rule.reported_from)(policy)?;
    // A large pool can legitimately open many long-lived sessions, so what the engine knows about them decides. A rate
    // alone doesn't establish one connection per request.
    if rate < limit || (rule.kept_open)(&evidence) {
        return None;
    }
    // A count of the whole server's connections is shared: said, with what it counts, but not graded on this
    // database (CLAUDE.md: mark shared counters and don't grade them). PostgreSQL's is this database's own.
    let shared = profile.signal_scope(policy, signal_id::NEW_CONNECTIONS) != MeasurementScope::Database;
    let severity = if !shared && rate >= limit * 5.0 && evidence.session_length().is_some_and(|s| s <= 1.0) {
        Severity::Medium
    } else {
        Severity::Low
    };
    Some(ConnectionChurn {
        database: server.database.clone(),
        product_label: profile.product(&server.product).map_or_else(|| profile.label(), |product| product.label),
        rule,
        evidence,
        rate,
        hours,
        native_period,
        shared,
        severity,
    })
}

fn verdict(churn: &ConnectionChurn<'_>) -> Verdict {
    Verdict {
        severity: churn.severity,
        confidence: Confidence::Medium,
        category: Category::Configuration,
        actionability: Actionability::OptionalImprovement,
    }
}

fn decision(case: ConnectionChurn<'_>) -> Decision<ConnectionChurn<'_>> {
    Decision {
        subject_key: "server".to_owned(),
        subject: Subject { kind: SubjectKind::Database, name: case.database.clone() },
        evidence: CheckEvidence {
            metrics: vec![MetricEvidence {
                key: Some(MetricKey::parse(RATE).expect("declared check metric")),
                value: MetricValue::Number { value: case.rate, unit: Unit::Count },
            }],
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(churn: &ConnectionChurn<'_>, wording: &Wording<'_>) -> Words {
    let mut words = Words::default();
    let rate = format::count(churn.rate);
    // Some engines count the sessions to this database, others those of the whole server with everything on it.
    words.title = if !churn.shared {
        t!("check.connection_churn.title.database", n = churn.rate, rate = &rate)
    } else {
        t!("check.connection_churn.title.server", n = churn.rate, rate = &rate)
    };
    let mut summary = vec![if let Some(period) = &churn.native_period {
        t!(
            "view.connection_outcomes.churn_period",
            rate = &rate,
            reset = format::moment(&period.reset_at),
            at = format::moment(&period.observed_at)
        )
    } else {
        (churn.rule.accepted)(&AcceptedConnections {
            product: churn.product_label,
            ago: &format::duration(churn.hours * 3_600_000.0),
            rate: &rate,
        })
    }];
    summary.push((churn.rule.explain)(&churn.evidence));
    summary.push(t!("check.connection_churn.summary.not_proof"));
    words.summary = summary.join(" ");
    if churn.shared {
        words.caveats.push(t!("check.connection_churn.caveat.shared", engine = churn.product_label));
    }
    words.impact_label = t!("check.connection_churn.impact", rate = &rate);
    words.metric_labels = vec![t!("check.connection_churn.metric.rate")];
    words.fix = Some((churn.rule.fix)(&churn.evidence, wording));
    words.verify = vec![t!("check.connection_churn.verify")];
    words.caveats.push(if churn.native_period.is_some() {
        t!("view.connection_outcomes.limit.current")
    } else {
        t!("check.connection_churn.caveat.since_startup")
    });
    words
}
