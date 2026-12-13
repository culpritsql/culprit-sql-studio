//! Register the connection pressure diagnosis with the admitted native rate, when represented.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::connection_churn::ConnectionChurnDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, Engine, SnapshotBase, t};

const ID: &str = "connection-churn";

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
    ConnectionChurnCheck: connection_churn_info,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> ConnectionChurnDiagnosis {
    let period = connection_period(source.wire(), source.engine())
        .map(|rate| Contributed::new(crate::analysis::portable::scan_origin(source, base), rate));
    ConnectionChurnDiagnosis::bind(CheckId::parse(ID).expect("declared check ID"), period)
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

fn connection_period(
    snapshot: &crate::SnapshotDraft,
    engine: Engine,
) -> Option<Option<culprit_model::resources::ConnectionOutcomeRate>> {
    snapshot.pressure.as_ref()?.native.connection_outcomes.as_ref().map(|read| {
        if !snapshot.compare_target_namespace(&read.target).allows_comparison() {
            return None;
        }
        read.rate_in(culprit_model::resources::ConnectionOutcomeMetricKind::SessionsEstablished, engine)
    })
}

#[cfg(test)]
mod native_period_tests {
    use super::{ConnectionChurnCheck, connection_period, t};
    use crate::{Pressure, SnapshotDraft as Snapshot};
    use culprit_model::SignalScope;
    use culprit_model::{
        Severity,
        resources::{Signal, SignalUnit},
    };

    fn snapshot() -> Snapshot {
        let read = crate::analysis::connection_outcomes::tests::snapshot(180000);
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        snapshot.server.database = "fixture".into();
        snapshot.bind_identity(read.target.database().unwrap().clone());
        snapshot.pressure = Some(Pressure {
            base: culprit_model::resources::Pressure {
                uptime_hours: Some(10000.0),
                signals: vec![Signal::new(
                    culprit_model::resources::signal_id::NEW_CONNECTIONS,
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
            culprit_model::resources::signal_id::SESSION_LENGTH,
            "controlled-other-mean",
            60000.0,
            SignalUnit::Seconds,
            SignalScope::SinceStartup,
        ));
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let period = connection_period(&snapshot, owner).flatten().unwrap();
        assert_eq!(period.per_second, 9007199254740993u64 as f64 / 86400.0);
        assert_eq!(period.seconds, 86_400.0);
        let finding = crate::analysis::checks::test_kit_run(&ConnectionChurnCheck, &snapshot).remove(0);
        assert_eq!(finding.severity, Severity::Low);
        assert!(!finding.summary.contains("60,000"), "recorded state time is not completed-session latency");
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
                        counter.reset = culprit_model::time::ResetMarker::Unknown;
                    }
                }
                "clock" => {
                    read.observations[0].counters.properties.remove("counter_observed_at");
                }
                "header" => read.sources[0].records = 0,
                "identity" => snapshot.identity = None,
                "database" => snapshot.server.database = "other".into(),
                "engine" => snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL,
                "incarnation" => {
                    let culprit_protocol::CollectionTarget::Database(database) = &mut read.target else {
                        unreachable!()
                    };
                    database.incarnation = Some("replacement-native-db".into());
                    snapshot.identity.as_mut().unwrap().incarnation = Some("original-native-db".into());
                }
                _ => unreachable!(),
            }
            let roster = culprit_portable_roster::builtin_roster();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            assert!(matches!(connection_period(&snapshot, owner), Some(None)), "{change}");
        }
    }
}
