//! The `connection-churn` check: New connections per second since startup (SQL Server logins, PostgreSQL 14+ sessions, MySQL and MariaDB Connections), with how long sessions last and how many came from a pool where the engine says.

use super::*;
use crate::evidence::Requirement as Evidence;

pub fn connection_churn_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("connection-churn").expect("declared check ID"),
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
    access: EngineAccess,
    rate: f64,
    uptime_hours: f64,
    native_period: Option<culprit_core::ConnectionOutcomeRate>,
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
    let Some(p) = snapshot.pressure.as_ref() else { return Vec::new() };
    let (rate, uptime_hours, native_period) = if let Some(read) = &p.connection_outcomes {
        if !read.target.snapshot_namespace_comparison(snapshot).allows_comparison() {
            return Vec::new();
        }
        let metric = culprit_core::ConnectionOutcomeMetricKind::SessionsEstablished;
        let rate = access.resolved().map_or_else(|| read.rate(metric), |engine| read.rate_in(metric, engine));
        let Some(rate) = rate else {
            return Vec::new();
        };
        (rate.per_second, rate.seconds / 3600.0, Some(rate))
    } else {
        let Some(rate) = p.signal(culprit_core::signal_id::NEW_CONNECTIONS).map(|s| s.value) else { return Vec::new() };
        let Some(hours) = p.uptime_hours.filter(|hours| *hours >= 1.0) else { return Vec::new() };
        (rate, hours, None)
    };
    let profile = access.profile();
    let server = profile.server_policy(&snapshot.server);
    let Some(spec) = profile.connection_churn_spec(server) else {
        return Vec::new();
    };
    let limit = spec.min_per_second;
    if rate < limit {
        return Vec::new();
    }
    let session_length =
        if native_period.is_none() { p.signal(culprit_core::signal_id::SESSION_LENGTH).map(|s| s.value) } else { None };
    let pooled_reuse = p.signal(culprit_core::signal_id::POOLED_REUSE).map(|s| s.value);
    // A large pool can legitimately open many long-lived sessions. Neither a rate nor a thread-cache miss ratio
    // establishes one connection per request. Known long-lived sessions / frequent pooled resets contradict it.
    if (spec.check_long_session_length && session_length.is_some_and(|s| s >= 60.0))
        || (spec.check_high_pooled_reuse && pooled_reuse.is_some_and(|s| s >= 90.0))
    {
        return Vec::new();
    }
    // A count of the whole server's connections is shared: said, with what it counts, but not graded on this
    // database (CLAUDE.md: mark shared counters and don't grade them). PostgreSQL's is this database's own.
    let shared = profile.signal_scope(server, culprit_core::signal_id::NEW_CONNECTIONS)
        != culprit_core::MeasurementScope::Database;
    let severity = if !shared && rate >= limit * 5.0 && session_length.is_some_and(|s| s <= 1.0) {
        Severity::Medium
    } else {
        Severity::Low
    };
    // A larger thread cache, where the server is configured, and never smaller than it is.
    let thread_cache = snapshot.setting("thread_cache_size").and_then(|s| s.value.trim().parse::<f64>().ok());
    vec![ConnectionChurn {
        access,
        rate,
        uptime_hours,
        native_period,
        session_length,
        pooled_reuse,
        thread_cache_misses: p.signal(culprit_core::signal_id::THREAD_CACHE_MISSES).map(|s| s.value),
        thread_cache,
        raise_thread_cache: spec.check_thread_cache && thread_cache.is_none_or(|n| n < THREAD_CACHE),
        shared,
        severity,
    }]
}

fn connection_churn_finding(snapshot: &Snapshot, churn: ConnectionChurn) -> Finding {
    use culprit_core::engines::{ConnectionChurnDetail, ConnectionChurnFix};
    let engine = churn.access.id();
    let profile = churn.access.profile();
    let spec = profile.connection_churn_spec(profile.server_policy(&snapshot.server));
    // Keyed on `server`, never the connection's name: finding ids travel into exports and agent briefs.
    let mut f = finding(
        "connection-churn",
        "server",
        Category::Configuration,
        subject(SubjectKind::Database, &snapshot.server.database),
    );
    let rate = format::count(churn.rate);
    // PostgreSQL counts sessions to this database; SQL Server's logins and MySQL's connections count the whole server,
    // every database and application on it.
    f.title = if !churn.shared {
        t!("check.connection_churn.title.database", n = churn.rate, rate = &rate)
    } else {
        t!("check.connection_churn.title.server", n = churn.rate, rate = &rate)
    };
    let mut summary = vec![if let Some(period) = &churn.native_period {
        t!("view.connection_outcomes.churn_period", rate = &rate, reset = &period.reset_at, at = &period.observed_at)
    } else {
        t!(
            "check.connection_churn.summary.accepted",
            engine = engine_name(snapshot, churn.access),
            ago = format::duration(churn.uptime_hours * 3_600_000.0),
            rate = &rate,
            scope = culprit_core::wire_name(&engine)
        )
    }];
    match spec.map(|s| s.detail).unwrap_or(ConnectionChurnDetail::None) {
        ConnectionChurnDetail::None => {}
        ConnectionChurnDetail::Static(key) => summary.push(culprit_core::i18n::t(key, &[])),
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
    f.summary = summary.join(" ");
    f.severity = churn.severity;
    if churn.shared {
        f.caveats.push(t!("check.connection_churn.caveat.shared", engine = engine_name(snapshot, churn.access)));
    }
    severity_score(&mut f);
    f.impact.set_label(t!("check.connection_churn.impact", rate = &rate));
    f.confidence = Confidence::Medium;
    f.metrics = vec![Metric::said(culprit_core::key!("check.connection_churn.metric.rate"), churn.rate, Unit::Count)];
    let cache_change = churn
        .raise_thread_cache
        .then(|| setting_change_in(&snapshot.server, "thread_cache_size", &format!("{THREAD_CACHE:.0}"), profile));
    f.fix = Some(match spec.map(|s| s.fix) {
        Some(ConnectionChurnFix::Static(key)) => {
            Fix { summary: culprit_core::i18n::t(key, &[]), sql: None, cost: None }
        }
        Some(ConnectionChurnFix::ThreadCache) => Fix {
            summary: match (&cache_change, churn.thread_cache) {
                (Some(change), _) => t!("check.connection_churn.fix.mysql_thread_cache", how = &change.how),
                (None, Some(n)) => t!("check.connection_churn.fix.mysql_cache_kept", threads = format::count(n)),
                (None, None) => t!("check.connection_churn.fix.mysql"),
            },
            sql: cache_change.and_then(|c| c.sql),
            cost: None,
        },
        None => Fix { summary: t!("check.connection_churn.fix.mssql"), sql: None, cost: None },
    });
    f.verify = vec![t!("check.connection_churn.verify")];
    f.caveats.push(if churn.native_period.is_some() {
        t!("view.connection_outcomes.limit.current")
    } else {
        t!("check.connection_churn.caveat.since_startup")
    });
    f
}

#[cfg(test)]
mod native_period_tests {
    use super::*;
    use culprit_core::{Pressure, Signal, SignalScope, SignalUnit};

    fn snapshot() -> Snapshot {
        let read = crate::connection_outcomes::tests::snapshot(180000);
        let mut snapshot = crate::waits::snapshot_with(culprit_core::engine_ids::POSTGRES);
        snapshot.server.database = "fixture".into();
        snapshot.bind_identity(read.target.database().unwrap().clone());
        snapshot.pressure = Some(Pressure {
            uptime_hours: Some(10000.0),
            signals: vec![Signal::new(
                culprit_core::signal_id::NEW_CONNECTIONS,
                "controlled-legacy-rate",
                999.0,
                SignalUnit::PerSecond,
                SignalScope::SinceStartup,
            )],
            connection_outcomes: Some(Box::new(read)),
            ..Default::default()
        });
        snapshot
    }

    #[test]
    fn a_native_reset_period_controls_churn_without_a_server_age_or_completed_session_latency() {
        let mut snapshot = snapshot();
        snapshot.pressure.as_mut().unwrap().signals.push(Signal::new(
            culprit_core::signal_id::SESSION_LENGTH,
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
            let read = snapshot.pressure.as_mut().unwrap().connection_outcomes.as_mut().unwrap();
            match change {
                "reset" => {
                    for counter in &mut read.observations[0].counters.counters {
                        counter.reset = culprit_core::ResetMarker::Unknown;
                    }
                }
                "clock" => {
                    read.observations[0].counters.properties.remove("counter_observed_at");
                }
                "header" => read.sources[0].records = 0,
                "identity" => snapshot.identity = None,
                "database" => snapshot.server.database = "other".into(),
                "engine" => snapshot.server.engine = culprit_core::engine_ids::MYSQL,
                "incarnation" => {
                    let culprit_core::telemetry::CollectionTarget::Database(database) = &mut read.target else {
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
