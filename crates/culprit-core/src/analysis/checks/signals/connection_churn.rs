//! The `connection-churn` check: New connections per second since startup (SQL Server logins, PostgreSQL 14+ sessions, MySQL and MariaDB Connections), with how long sessions last and how many came from a pool where the engine says.

use super::*;
use crate::analysis::checks::pressure::kit::{self, ScanEvidence};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, Scan, Verdict, Wording, Words,
    evidence::Requirement,
};
use culprit_model::{
    CheckId, Engine, Result, ServerInfo, SettingChange,
    finding::{Actionability, DashboardSignalSlot},
    resources::Pressure as PortablePressure,
};
use std::sync::LazyLock;

const ID: &str = "connection-churn";
const RATE: &str = key!("check.connection_churn.metric.rate");

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Configuration);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().operational_signals);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ConnectionChurn);
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration
});

pub(crate) struct ConnectionChurnDiagnosis<'s> {
    /// An owner-qualified period, including a represented read without a usable rate.
    pub period: Option<&'s ScanEvidence<Option<crate::ConnectionOutcomeRate>>>,
}

impl Diagnosis for ConnectionChurnDiagnosis<'_> {
    type Case<'s> = ConnectionChurn;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let period = self.period.map(|period| period.open(scan).cloned()).transpose()?;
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

culprit_check_kit::diagnose!(ConnectionChurnDiagnosis<'_>);

pub fn connection_churn_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.connection_churn.info.title"),
        category: Category::Configuration,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.connection_churn.info.description"),
    }
}

check!(
    ConnectionChurnCheck: connection_churn_info, select = roster,
    decide = new_connections, policy = admitted,
    render = connection_churn_finding,
    case<'s> = ConnectionChurn,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

/// A thread cache this large is enough: the fix raises a smaller one to it, never lowers one.
const THREAD_CACHE: f64 = 64.0;

/// New connections a second since the server started, above the engine's bar, and what the engine says about them.
pub struct ConnectionChurn {
    engine: Engine,
    database: String,
    product_label: &'static str,
    spec: crate::engines::ConnectionChurnSpec,
    rate: f64,
    uptime_hours: f64,
    native_period: Option<crate::ConnectionOutcomeRate>,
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

fn new_connections(snapshot: &Snapshot, access: EngineAccess) -> Vec<ConnectionChurn> {
    let Some(pressure) = snapshot.pressure.as_ref() else { return Vec::new() };
    let engine = access.resolved().expect("check access is admitted");
    let period = connection_period(snapshot, engine);
    let cache = snapshot.setting("thread_cache_size").and_then(|s| s.value.trim().parse::<f64>().ok());
    churn_case(&snapshot.server, engine, Some(&pressure.base), period, cache).into_iter().collect()
}

pub(crate) fn connection_period(snapshot: &Snapshot, engine: Engine) -> Option<Option<crate::ConnectionOutcomeRate>> {
    snapshot.pressure.as_ref()?.native.connection_outcomes.as_ref().map(|read| {
        if !read.target.snapshot_namespace_comparison(snapshot).allows_comparison() {
            return None;
        }
        read.rate_in(crate::ConnectionOutcomeMetricKind::SessionsEstablished, engine)
    })
}

fn churn_case(
    server: &ServerInfo,
    engine: Engine,
    pressure: Option<&PortablePressure>,
    period: Option<Option<crate::ConnectionOutcomeRate>>,
    thread_cache: Option<f64>,
) -> Option<ConnectionChurn> {
    let p = pressure?;
    let (rate, uptime_hours, native_period) = if let Some(native) = period {
        let rate = native?;
        (rate.per_second, rate.seconds / 3600.0, Some(rate))
    } else {
        let rate = p.signal(crate::signal_id::NEW_CONNECTIONS)?.value;
        let hours = p.uptime_hours.filter(|hours| *hours >= 1.0)?;
        (rate, hours, None)
    };
    let profile = engine.spec();
    let policy = profile.server_policy(server);
    let spec = profile.connection_churn_spec(policy)?;
    let limit = spec.min_per_second;
    if rate < limit {
        return None;
    }
    let session_length =
        if native_period.is_none() { p.signal(crate::signal_id::SESSION_LENGTH).map(|s| s.value) } else { None };
    let pooled_reuse = p.signal(crate::signal_id::POOLED_REUSE).map(|s| s.value);
    // A large pool can legitimately open many long-lived sessions. Neither a rate nor a thread-cache miss ratio
    // establishes one connection per request. Known long-lived sessions / frequent pooled resets contradict it.
    if (spec.check_long_session_length && session_length.is_some_and(|s| s >= 60.0))
        || (spec.check_high_pooled_reuse && pooled_reuse.is_some_and(|s| s >= 90.0))
    {
        return None;
    }
    // A count of the whole server's connections is shared: said, with what it counts, but not graded on this
    // database (CLAUDE.md: mark shared counters and don't grade them). PostgreSQL's is this database's own.
    let shared = profile.signal_scope(policy, crate::signal_id::NEW_CONNECTIONS) != crate::MeasurementScope::Database;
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
        thread_cache_misses: p.signal(crate::signal_id::THREAD_CACHE_MISSES).map(|s| s.value),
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
        subject: subject(SubjectKind::Database, &case.database),
        evidence: CheckEvidence { metrics: vec![kit::number(RATE, case.rate, Unit::Count)], ..Default::default() },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(churn: &ConnectionChurn, setting_change: impl Fn(&str, &str) -> SettingChange) -> Words {
    use crate::engines::{ConnectionChurnDetail, ConnectionChurnFix};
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
        ConnectionChurnDetail::Static(key) => summary.push(crate::i18n::t(key, &[])),
        ConnectionChurnDetail::SessionLength => {
            summary.push(t!("check.connection_churn.detail.postgres"));
            if let Some(s) = churn.session_length {
                summary.push(t!("check.connection_churn.detail.session_length", length = format::duration(s * 1000.0)));
            }
        }
        ConnectionChurnDetail::PooledReuse => summary.push(match churn.pooled_reuse {
            Some(pct) => t!("check.connection_churn.detail.pooled_reuse", percent = format!("{pct:.0}")),
            None => t!("check.connection_churn.detail.mssql"),
        }),
        ConnectionChurnDetail::ThreadCacheMisses => summary.push(match churn.thread_cache_misses {
            Some(pct) => t!("check.connection_churn.detail.thread_cache_misses", percent = format!("{pct:.0}")),
            None => t!("check.connection_churn.detail.mysql"),
        }),
    }
    summary.push(t!("check.connection_churn.summary.not_proof"));
    words.summary = summary.join(" ");
    if churn.shared {
        words.caveats.push(t!("check.connection_churn.caveat.shared", engine = churn.product_label));
    }
    words.impact_label = t!("check.connection_churn.impact", rate = &rate);
    words.metric_labels = vec![t!("check.connection_churn.metric.rate")];
    let cache_change =
        churn.raise_thread_cache.then(|| setting_change("thread_cache_size", &format!("{THREAD_CACHE:.0}")));
    words.fix = Some(match churn.spec.fix {
        ConnectionChurnFix::Static(key) => Fix { summary: crate::i18n::t(key, &[]), sql: None, cost: None },
        ConnectionChurnFix::ThreadCache => Fix {
            summary: match (&cache_change, churn.thread_cache) {
                (Some(change), _) => t!("check.connection_churn.fix.mysql_thread_cache", how = &change.how),
                (None, Some(n)) => t!("check.connection_churn.fix.mysql_cache_kept", threads = format::count(n)),
                (None, None) => t!("check.connection_churn.fix.mysql"),
            },
            sql: cache_change.and_then(|c| c.sql),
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

fn connection_churn_finding(snapshot: &Snapshot, case: ConnectionChurn) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case, |name, value| setting_change_in(&snapshot.server, name, value, case.engine.spec()));
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}

#[cfg(test)]
mod native_period_tests {
    use super::*;
    use crate::{Pressure, Signal, SignalUnit};
    use culprit_model::SignalScope;

    fn snapshot() -> Snapshot {
        let read = crate::analysis::connection_outcomes::tests::snapshot(180000);
        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES);
        snapshot.server.database = "fixture".into();
        snapshot.bind_identity(read.target.database().unwrap().clone());
        snapshot.pressure = Some(Pressure {
            base: culprit_model::resources::Pressure {
                uptime_hours: Some(10000.0),
                signals: vec![Signal::new(
                    crate::signal_id::NEW_CONNECTIONS,
                    "controlled-legacy-rate",
                    999.0,
                    SignalUnit::PerSecond,
                    SignalScope::SinceStartup,
                )],
                ..Default::default()
            },
            native: crate::waits::PressureNative { connection_outcomes: Some(Box::new(read)), ..Default::default() },
        });
        snapshot
    }

    #[test]
    fn a_native_reset_period_controls_churn_without_a_server_age_or_completed_session_latency() {
        let mut snapshot = snapshot();
        snapshot.pressure.as_mut().unwrap().signals.push(Signal::new(
            crate::signal_id::SESSION_LENGTH,
            "controlled-other-mean",
            60000.0,
            SignalUnit::Seconds,
            SignalScope::SinceStartup,
        ));
        let cases = new_connections(&snapshot, test_access(&snapshot));
        let [case] = cases.as_slice() else { panic!("one own-period session-rate observation") };
        assert_eq!(case.rate, 9007199254740993u64 as f64 / 86400.0);
        assert_eq!(case.uptime_hours, 24.0);
        assert!(case.session_length.is_none(), "recorded state time is not completed-session latency");
        assert_eq!(case.severity, Severity::Low);
        let finding = connection_churn_finding(&snapshot, new_connections(&snapshot, test_access(&snapshot)).remove(0));
        assert!(finding.summary.contains("2020-01-01T00:00:00Z"));
        assert!(!finding.caveats.contains(&t!("check.connection_churn.caveat.since_startup")));
    }

    #[test]
    fn unknown_or_invalid_native_evidence_never_borrows_legacy_rate_age_or_another_database() {
        for change in ["reset", "clock", "header", "identity", "database", "engine", "incarnation"] {
            let mut snapshot = snapshot();
            let read = snapshot.pressure.as_mut().unwrap().native.connection_outcomes.as_mut().unwrap();
            match change {
                "reset" => {
                    for counter in &mut read.observations[0].counters.counters {
                        counter.reset = crate::ResetMarker::Unknown;
                    }
                }
                "clock" => {
                    read.observations[0].counters.properties.remove("counter_observed_at");
                }
                "header" => read.sources[0].records = 0,
                "identity" => snapshot.identity = None,
                "database" => snapshot.server.database = "other".into(),
                "engine" => snapshot.server.engine = crate::engine_ids::MYSQL,
                "incarnation" => {
                    let crate::telemetry::CollectionTarget::Database(database) = &mut read.target else {
                        unreachable!()
                    };
                    database.incarnation = Some("replacement-native-db".into());
                    snapshot.identity.as_mut().unwrap().incarnation = Some("original-native-db".into());
                }
                _ => unreachable!(),
            }
            assert!(new_connections(&snapshot, test_access(&snapshot)).is_empty(), "{change}");
        }
    }
}
