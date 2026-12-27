//! Register the connection pressure diagnosis with the admitted native rate, when represented.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::Contributed;
use culprit_checks::connection_churn::ConnectionChurnDiagnosis;

#[cfg(test)]
use culprit_model::t;
use culprit_model::{Engine, SnapshotBase};

check!(ConnectionChurnCheck: culprit_checks::connection_churn::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> ConnectionChurnDiagnosis {
    let period = connection_period(source.wire(), source.engine())
        .map(|rate| Contributed::new(crate::analysis::portable::scan_origin(source, base), rate));
    ConnectionChurnDiagnosis::bind(period)
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

/// The rate that the scan's own row of counters gives. `None` if there is no such row, or if it names no reset: the
/// total of new connections then says itself since when it counts. `Some(None)` for a row that proves nothing here.
fn connection_period(
    snapshot: &crate::SnapshotDraft,
    engine: Engine,
) -> Option<Option<culprit_model::resources::ConnectionOutcomeRate>> {
    let read = snapshot.pressure.as_ref()?.native.connection_outcomes.as_ref()?;
    if !snapshot.compare_target_namespace(&read.target).allows_comparison() {
        return Some(None);
    }
    let established = culprit_model::resources::ConnectionOutcomeMetricKind::SessionsEstablished;
    (!read.is_undated(established, engine)).then(|| read.rate_in(established, engine))
}

#[cfg(test)]
mod native_period_tests {
    use super::{ConnectionChurnCheck, connection_period, t};
    use crate::{Pressure, SnapshotDraft as Snapshot};
    use culprit_model::{
        CounterStart, Severity, SignalScope,
        resources::{Signal, SignalUnit},
        time::ResetMarker,
    };

    fn snapshot() -> Snapshot {
        let read = crate::analysis::connection_outcomes::tests::snapshot(180000);
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        snapshot.server.database = "fixture".into();
        snapshot.bind_identity(read.target.database().unwrap().clone());
        snapshot.pressure = Some(Pressure {
            base: culprit_model::resources::Pressure {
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
        assert!(!finding.caveats.contains(&t!("check.connection_churn.caveat.average")));
    }

    /// Nobody ever reset these statistics, so the row itself names no time. The server still knows when its data was set
    /// up, and the total says so.
    #[test]
    fn counters_that_were_never_reset_count_since_the_servers_data_was_set_up() {
        let mut never_reset = snapshot();
        let pressure = never_reset.pressure.as_mut().unwrap();
        for counter in &mut pressure.native.connection_outcomes.as_mut().unwrap().observations[0].counters.counters {
            counter.reset = ResetMarker::Unknown;
        }
        let found = |snapshot: &Snapshot| crate::analysis::checks::test_kit_run(&ConnectionChurnCheck, snapshot);
        assert!(found(&never_reset).is_empty(), "nobody says since when");

        crate::dated_counters::counted_for(&mut never_reset, 48.0);
        let total = &mut never_reset.pressure.as_mut().unwrap().signals[0];
        total.counted_from.as_mut().unwrap().proof = CounterStart::ServerSetUp;
        let [finding] = found(&never_reset).try_into().unwrap();
        assert!(finding.summary.contains("999 new connections a second"), "{}", finding.summary);
        assert!(finding.summary.contains("in the 2 days since the server's data was set up"), "{}", finding.summary);
        assert!(finding.caveats.contains(&t!("check.connection_churn.caveat.average")));
    }

    #[test]
    fn invalid_native_evidence_never_borrows_a_total_or_another_database() {
        for change in ["clock", "header", "identity", "database", "engine", "incarnation"] {
            let mut snapshot = snapshot();
            let read = snapshot.pressure.as_mut().unwrap().native.connection_outcomes.as_mut().unwrap();
            match change {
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
