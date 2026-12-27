//! Interpret admitted connection outcomes using the issuing engine's measured scope and churn policy.

use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue,
    Scan, SharedCheck, Verdict, Wording, Words,
    connection_churn::{AcceptedConnections, ConnectionChurnRule, ConnectionEvidence},
    counter_period::CounterPeriod,
    evidence::requirements::Requirement,
};
use culprit_model::finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind};
use culprit_model::resources::{ConnectionOutcomeRate, Pressure, signal_id};
use culprit_model::{MeasurementScope, MetricKey, Result, Severity, Unit, UtcInstant, format, key, t};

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
        let accepted = match period {
            Some(native) => native.and_then(Accepted::of_native),
            None => Accepted::of_signal(pressure, fields.taken_at.as_str()),
        };
        Ok(accepted.and_then(|accepted| churn_case(scan, rule, accepted)).into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, wording)
    }
}

culprit_check_kit::diagnose!(ConnectionChurnDiagnosis);

/// New connections a second, and the time that they were counted in.
struct Accepted {
    per_second: f64,
    since: UtcInstant,
    over: Over,
}

enum Over {
    /// Between two moments that the counter's own row names.
    Native(ConnectionOutcomeRate),
    /// What the reader of this total found out about its start.
    Total(CounterPeriod),
}

impl Accepted {
    fn of_native(rate: ConnectionOutcomeRate) -> Option<Self> {
        let since = UtcInstant::parse(&rate.reset_at).ok()?;
        Some(Self { per_second: rate.per_second, since, over: Over::Native(rate) })
    }

    fn of_signal(pressure: &Pressure, taken_at: &str) -> Option<Self> {
        let opened = pressure.signal(&MetricKey::from_static(signal_id::NEW_CONNECTIONS))?;
        let from = opened.counted_from.as_ref()?;
        from.hours_until(taken_at).filter(|hours| *hours >= 1.0)?;
        let period = CounterPeriod::since(from, taken_at)?;
        Some(Self { per_second: opened.value, since: from.at.clone(), over: Over::Total(period) })
    }
}

/// New connections a second above the engine's bar, and what the engine says about them.
pub struct ConnectionChurn<'s> {
    database: String,
    product_label: &'static str,
    rule: &'static ConnectionChurnRule,
    evidence: ConnectionEvidence<'s>,
    rate: f64,
    over: Over,
    /// A count of the whole server's connections: said, but not graded on this database.
    shared: bool,
    severity: Severity,
}

fn churn_case<'s>(
    scan: &Scan<'s>,
    rule: &'static ConnectionChurnRule,
    accepted: Accepted,
) -> Option<ConnectionChurn<'s>> {
    let (server, engine, fields) = (scan.server(), scan.engine(), scan.base().fields());
    let Accepted { per_second: rate, since: counted_since, over } = accepted;
    let evidence =
        ConnectionEvidence { pressure: fields.pressure.as_ref()?, settings: &fields.settings, counted_since };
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
        over,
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
    let mut summary = vec![match &churn.over {
        Over::Native(period) => t!(
            "view.connection_outcomes.churn_period",
            rate = &rate,
            reset = format::moment(&period.reset_at),
            at = format::moment(&period.observed_at)
        ),
        Over::Total(period) => (churn.rule.accepted)(&AcceptedConnections { period: &period.say(), rate: &rate }),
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
    words.caveats.push(match churn.over {
        Over::Native(_) => t!("view.connection_outcomes.limit.current"),
        Over::Total(_) => t!("check.connection_churn.caveat.average"),
    });
    words
}
