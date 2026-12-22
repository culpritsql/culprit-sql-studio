//! Interpret admitted connection outcomes using the issuing engine's measured scope and churn policy.

use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue,
    Scan, Verdict, Wording, Words, evidence::requirements::Requirement,
};
use culprit_model::finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind};
use culprit_model::resources::{ConnectionOutcomeRate, Pressure as PortablePressure, signal_id};
use culprit_model::{
    CheckId, Engine, Fix, MeasurementScope, MetricKey, Result, ServerInfo, SettingChange, Severity, Unit, format, key,
    t,
};

const RATE: &str = key!("check.connection_churn.metric.rate");

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("connection-churn").expect("declared check ID"),
        Category::Configuration,
        &[Requirement::Pressure { signal: None, timed_files: false, complete: false }],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.connection_churn.info.title"),
            description: culprit_model::t!("check.connection_churn.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().operational_signals);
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
    type Case<'s> = ConnectionChurn;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let period = self.period.as_ref().map(|period| scan.contribution(period).cloned()).transpose()?;
        let cache = fields
            .settings
            .iter()
            .find(|setting| setting.name.eq_ignore_ascii_case("thread_cache_size"))
            .and_then(|setting| setting.value.trim().parse::<f64>().ok());
        Ok(churn_case(scan.server(), scan.engine(), fields.pressure.as_ref(), period, cache)
            .into_iter()
            .map(decision)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, |name, value| wording.setting_change(name, value))
    }
}

culprit_check_kit::diagnose!(ConnectionChurnDiagnosis);

/// A thread cache this large is enough: the fix raises a smaller one to it, never lowers one.
const THREAD_CACHE: f64 = 64.0;

/// New connections a second since the server started, above the engine's bar, and what the engine says about them.
pub struct ConnectionChurn {
    engine: Engine,
    database: String,
    product_label: &'static str,
    spec: culprit_model::ConnectionChurnSpec,
    rate: f64,
    uptime_hours: f64,
    native_period: Option<ConnectionOutcomeRate>,
    /// PostgreSQL: how long its sessions last, in seconds.
    session_length: Option<f64>,
    /// SQL Server: resets against resets plus new logins, as a percentage.
    pooled_reuse: Option<f64>,
    /// MySQL: connections that found the thread cache empty, as a percentage.
    thread_cache_misses: Option<f64>,
    /// MySQL: the thread cache it keeps now, and whether the fix raises it to [`THREAD_CACHE`].
    thread_cache: Option<f64>,
    raise_thread_cache: bool,
    /// A count of the whole server's connections: said, but not graded on this database.
    shared: bool,
    severity: Severity,
}

fn churn_case(
    server: &ServerInfo,
    engine: Engine,
    pressure: Option<&PortablePressure>,
    period: Option<Option<ConnectionOutcomeRate>>,
    thread_cache: Option<f64>,
) -> Option<ConnectionChurn> {
    let p = pressure?;
    let (rate, uptime_hours, native_period) = if let Some(native) = period {
        let rate = native?;
        (rate.per_second, rate.seconds / 3600.0, Some(rate))
    } else {
        let rate = p.signal(&MetricKey::from_static(signal_id::NEW_CONNECTIONS))?.value;
        let hours = p.uptime_hours.filter(|hours| *hours >= 1.0)?;
        (rate, hours, None)
    };
    let profile = engine.spec();
    let Ok(policy) = profile.server_policy(server) else {
        return None;
    };
    let spec = profile.connection_churn_spec(policy)?;
    let limit = spec.min_per_second;
    if rate < limit {
        return None;
    }
    let session_length = if native_period.is_none() {
        p.signal(&MetricKey::from_static(signal_id::SESSION_LENGTH)).map(|s| s.value)
    } else {
        None
    };
    let pooled_reuse = p.signal(&MetricKey::from_static(signal_id::POOLED_REUSE)).map(|s| s.value);
    // A large pool can legitimately open many long-lived sessions. Neither a rate nor a thread-cache miss ratio
    // establishes one connection per request. Known long-lived sessions / frequent pooled resets contradict it.
    if (spec.check_long_session_length && session_length.is_some_and(|s| s >= 60.0))
        || (spec.check_high_pooled_reuse && pooled_reuse.is_some_and(|s| s >= 90.0))
    {
        return None;
    }
    // A count of the whole server's connections is shared: said, with what it counts, but not graded on this
    // database (CLAUDE.md: mark shared counters and don't grade them). PostgreSQL's is this database's own.
    let shared = profile.signal_scope(policy, signal_id::NEW_CONNECTIONS) != MeasurementScope::Database;
    let severity = if !shared && rate >= limit * 5.0 && session_length.is_some_and(|s| s <= 1.0) {
        Severity::Medium
    } else {
        Severity::Low
    };
    // A larger thread cache, where the server is configured, and never smaller than it is.
    Some(ConnectionChurn {
        engine,
        database: server.database.clone(),
        product_label: profile.product(&server.product).map_or_else(|| profile.label(), |product| product.label),
        spec,
        rate,
        uptime_hours,
        native_period,
        session_length,
        pooled_reuse,
        thread_cache_misses: p.signal(&MetricKey::from_static(signal_id::THREAD_CACHE_MISSES)).map(|s| s.value),
        thread_cache,
        raise_thread_cache: spec.check_thread_cache && thread_cache.is_none_or(|n| n < THREAD_CACHE),
        shared,
        severity,
    })
}

fn verdict(churn: &ConnectionChurn) -> Verdict {
    Verdict {
        severity: churn.severity,
        confidence: Confidence::Medium,
        category: Category::Configuration,
        actionability: Actionability::OptionalImprovement,
    }
}

fn decision(case: ConnectionChurn) -> Decision<ConnectionChurn> {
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

fn words(
    churn: &ConnectionChurn,
    setting_change: impl Fn(&str, &culprit_model::SettingValue<'_>) -> SettingChange,
) -> Words {
    use culprit_model::{ConnectionChurnDetail, ConnectionChurnFix};
    let mut words = Words::default();
    let rate = format::count(churn.rate);
    // PostgreSQL counts sessions to this database; SQL Server's logins and MySQL's connections count the whole server,
    // every database and application on it.
    words.title = if !churn.shared {
        t!("check.connection_churn.title.database", n = churn.rate, rate = &rate)
    } else {
        t!("check.connection_churn.title.server", n = churn.rate, rate = &rate)
    };
    let mut summary = vec![if let Some(period) = &churn.native_period {
        t!("view.connection_outcomes.churn_period", rate = &rate, reset = &period.reset_at, at = &period.observed_at)
    } else {
        t!(
            "check.connection_churn.summary.accepted",
            engine = churn.product_label,
            ago = format::duration(churn.uptime_hours * 3_600_000.0),
            rate = &rate,
            scope = churn.engine.id().as_str()
        )
    }];
    match churn.spec.detail {
        ConnectionChurnDetail::None => {}
        ConnectionChurnDetail::Static(key) => summary.push(culprit_model::i18n::t(key, &[])),
        ConnectionChurnDetail::SessionLength { explanation } => {
            summary.push(culprit_model::i18n::t(explanation, &[]));
            if let Some(s) = churn.session_length {
                summary.push(t!("check.connection_churn.detail.session_length", length = format::duration(s * 1000.0)));
            }
        }
        ConnectionChurnDetail::PooledReuse { fallback } => summary.push(match churn.pooled_reuse {
            Some(pct) => {
                t!("check.connection_churn.detail.pooled_reuse", percent = format::digits(format!("{pct:.0}")))
            }
            None => culprit_model::i18n::t(fallback, &[]),
        }),
        ConnectionChurnDetail::ThreadCacheMisses { fallback } => summary.push(match churn.thread_cache_misses {
            Some(pct) => {
                t!("check.connection_churn.detail.thread_cache_misses", percent = format::digits(format!("{pct:.0}")))
            }
            None => culprit_model::i18n::t(fallback, &[]),
        }),
    }
    summary.push(t!("check.connection_churn.summary.not_proof"));
    words.summary = summary.join(" ");
    if churn.shared {
        words.caveats.push(t!("check.connection_churn.caveat.shared", engine = churn.product_label));
    }
    words.impact_label = t!("check.connection_churn.impact", rate = &rate);
    words.metric_labels = vec![t!("check.connection_churn.metric.rate")];
    let cache_change = churn
        .raise_thread_cache
        .then(|| setting_change("thread_cache_size", &culprit_model::SettingValue::number(THREAD_CACHE as i64)));
    words.fix = Some(match churn.spec.fix {
        ConnectionChurnFix::Static(key) => Fix { summary: culprit_model::i18n::t(key, &[]), sql: None, cost: None },
        ConnectionChurnFix::ThreadCache { raise, kept, fallback } => Fix {
            summary: match (&cache_change, churn.thread_cache) {
                (Some(change), _) => culprit_model::i18n::t(raise, &[("how", (&change.how).into())]),
                (None, Some(n)) => culprit_model::i18n::t(kept, &[("threads", format::count(n).into())]),
                (None, None) => culprit_model::i18n::t(fallback, &[]),
            },
            sql: cache_change.and_then(|c| c.sql).map(culprit_model::SuggestedSql::advice),
            cost: None,
        },
    });
    words.verify = vec![t!("check.connection_churn.verify")];
    words.caveats.push(if churn.native_period.is_some() {
        t!("view.connection_outcomes.limit.current")
    } else {
        t!("check.connection_churn.caveat.since_startup")
    });
    words
}
