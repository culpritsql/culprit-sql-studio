//! Health counters describe what was measured. A ratio, a lifetime peak or a shared server counter alone cannot
//! establish pressure in this database. This preparation also corrects grades and wording in saved scans.

use super::{EngineAccess, Finding};
use crate::SnapshotDraft as Snapshot;

/// Queue and cleanup grades use the final findings, including their amount, scope and confidence rules. A tile
/// cannot independently escalate a one-off queue or a harmless transaction just because it crossed a raw threshold.
pub(crate) fn grade_findings(snapshot: &mut Snapshot, findings: &[Finding], access: EngineAccess) {
    let Some(pressure) = snapshot.pressure.as_mut() else { return };
    culprit_checks::health::grade_signals(
        access.resolved(),
        &mut pressure.base,
        &super::graded_declarations(),
        findings.iter().map(|finding| &finding.base),
    );
}

#[cfg(test)]
pub(super) fn grade_on_evidence(snapshot: &mut Snapshot) {
    let access = crate::analysis::test_engine_access(snapshot);
    grade_on_evidence_in(snapshot, access);
}

pub(crate) fn grade_on_evidence_in(snapshot: &mut Snapshot, access: EngineAccess) {
    let selected = snapshot.options.as_ref().map(|o| o.window_in_minutes());
    let pressure = crate::native_spec(access.resolved()).pressure();
    culprit_checks::health::select_measurements(
        &mut snapshot.resources,
        snapshot.deadlocks.as_mut(),
        &snapshot.taken_at,
        selected,
    );
    if let Some(p) = snapshot.pressure.as_mut() {
        culprit_checks::health::normalize_pressure_signals(&mut p.base, &snapshot.server, access.resolved());
    }
    pressure.refresh_resource_signals(&snapshot.resources, &snapshot.taken_at, selected, &mut snapshot.pressure);
}

#[cfg(test)]
mod tests {
    use super::grade_on_evidence;
    use crate::{Pressure, ResourceSample, SnapshotDraft as Snapshot};
    use culprit_check_kit::settings::parse_epoch_seconds;
    use culprit_model::resources::{Signal, SignalStatus, SignalThresholds, SignalUnit};
    use culprit_model::{Severity, SignalScope, format, t};

    fn grade_findings(snapshot: &mut Snapshot, findings: &[crate::Finding]) {
        let owner = crate::analysis::test_engine_access(snapshot);
        super::grade_findings(snapshot, findings, owner);
    }

    #[test]
    fn foreign_health_keys_cannot_replace_the_recorded_label_or_supplier_context() {
        use culprit_model::resources::signal_id;
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let key = if owner.id() == culprit_portable_roster::engine_ids::MSSQL {
                signal_id::CACHE_HIT
            } else {
                signal_id::SIGNAL_WAIT
            };
            let mut s = crate::analysis::waits::snapshot_with(owner.id());
            let mut signal = Signal::new(key, "Recorded reading", 17.0, SignalUnit::Percent, SignalScope::Cumulative)
                .with_context("Recorded context".into());
            signal.measurement_scope = Some(culprit_model::MeasurementScope::Database);
            s.pressure.get_or_insert_with(Pressure::default).signals = vec![signal];
            grade_on_evidence(&mut s);
            let reading = &s.pressure.as_ref().unwrap().signals[0];
            assert_eq!(reading.label, "Recorded reading", "{}", owner.id());
            assert_eq!(reading.healthy.as_deref(), Some("Recorded context"), "{}", owner.id());
            assert_eq!(reading.status, SignalStatus::Info);
            assert_eq!(reading.value, 17.0);
        }
    }

    #[test]
    fn native_connection_rates_keep_database_scope_but_instance_only_counters_are_removed() {
        use culprit_model::resources::signal_id;
        let signal =
            Signal::new(signal_id::NEW_CONNECTIONS, "Connections", 5.0, SignalUnit::Count, SignalScope::Sampled);
        let mut pg = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        pg.pressure.get_or_insert_with(Pressure::default).signals = vec![signal.clone()];
        grade_on_evidence(&mut pg);
        let restored = &pg.pressure.as_ref().unwrap().signals[0];
        assert_eq!(restored.measurement_scope, Some(culprit_model::MeasurementScope::Database));
        assert_eq!(restored.healthy, Some(t!("health.explain.new_connections")));

        let mut managed = azure(|_| 1.0);
        managed.pressure.get_or_insert_with(Pressure::default).signals = vec![signal];
        grade_on_evidence(&mut managed);
        assert!(
            managed.pressure.as_ref().unwrap().signals.iter().all(|reading| reading.key != signal_id::NEW_CONNECTIONS)
        );
    }

    #[test]
    fn foreign_queue_names_authorize_neither_an_alarm_nor_an_empty_queue() {
        use culprit_model::resources::signal_id;
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            if owner.id() == culprit_portable_roster::engine_ids::MSSQL {
                continue;
            }
            let mut s = crate::analysis::waits::snapshot_with(owner.id());
            let pressure = s.pressure.get_or_insert_with(Pressure::default);
            pressure.signals =
                [signal_id::THREADPOOL_WAITING, signal_id::MEMORY_GRANTS_PENDING, signal_id::COMPILATION_WAITING]
                    .into_iter()
                    .flat_map(|key| {
                        [0.0, 3.0].map(|value| Signal::new(key, key, value, SignalUnit::Count, SignalScope::Now))
                    })
                    .collect();
            let assert_context_only = |snapshot: &Snapshot| {
                let readings = &snapshot.pressure.as_ref().unwrap().signals;
                assert_eq!(readings.len(), 6);
                for reading in readings {
                    assert_eq!(reading.status, SignalStatus::Info, "{} {} {}", owner.id(), reading.key, reading.value);
                    assert!(reading.healthy.is_none(), "{} {}", owner.id(), reading.key);
                }
            };
            grade_on_evidence(&mut s);
            assert_context_only(&s);
            grade_findings(&mut s, &[]);
            assert_context_only(&s);
        }
    }

    #[test]
    fn cumulative_counters_cannot_borrow_an_unrelated_age_or_a_current_queue_verdict() {
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let signal = |key, scope| Signal {
            measurement_scope: Some(culprit_model::MeasurementScope::Database),
            ..Signal::new(key, key, 5.0, SignalUnit::Count, scope)
                .graded("test threshold".into(), SignalThresholds::AtLeast { watch: 1.0, bad: 2.0 })
        };
        snapshot.pressure = Some(Pressure {
            base: culprit_model::resources::Pressure {
                uptime_hours: Some(240.0),
                signals: vec![
                    signal("native-recorded-total", SignalScope::Cumulative),
                    signal("memory-grants-pending", SignalScope::Cumulative),
                    signal("native-current-gauge", SignalScope::Now),
                    signal("threadpool-waiting", SignalScope::Now),
                ],
                ..Default::default()
            },
            ..Default::default()
        });
        grade_on_evidence(&mut snapshot);
        let signals = &snapshot.pressure.as_ref().unwrap().signals;
        assert_eq!(signals[0].status, SignalStatus::Info);
        assert_eq!(signals[1].status, SignalStatus::Info);
        assert_eq!(signals[2].status, SignalStatus::Bad);
        assert_eq!(signals[3].status, SignalStatus::Watch);

        // Later finding refinement must not make even a recorded zero imply a currently empty grant queue.
        snapshot.pressure.as_mut().unwrap().signals[1].value = 0.0;
        grade_findings(&mut snapshot, &[]);
        assert_eq!(snapshot.pressure.as_ref().unwrap().signals[1].status, SignalStatus::Info);
        assert_eq!(snapshot.pressure.as_ref().unwrap().signals[2].status, SignalStatus::Bad);
    }

    #[test]
    fn signal_context_uses_the_reader_language_and_discards_unbound_text() {
        let minimum = 1_200.0;
        let signal = Signal::new(
            culprit_model::resources::signal_id::COMPILATION_WAITING,
            culprit_model::message!(
                "provider.mssql.signal.compilation_waiting",
                minimum = culprit_model::i18n::MessageValue::Duration(minimum)
            ),
            1.0,
            SignalUnit::Count,
            SignalScope::Now,
        )
        .with_context(culprit_model::message!(
            "provider.mssql.signal.compilation_waiting.context",
            minimum = culprit_model::i18n::MessageValue::Duration(minimum)
        ));
        assert!(signal.healthy.is_none());
        let mut stored = serde_json::to_value(&signal).unwrap();
        let recovered = serde_json::from_value::<Signal>(stored.clone()).unwrap();
        stored.as_object_mut().unwrap().remove("healthy_message");
        stored["healthy"] = "stale explanation".into();
        let unbound = serde_json::from_value::<Signal>(stored).unwrap();
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.pressure = Some(Pressure {
            base: culprit_model::resources::Pressure { signals: vec![recovered, unbound], ..Default::default() },
            ..Default::default()
        });
        for language in ["fr", "en", "de", "en"] {
            culprit_model::i18n::scope(language, || {
                grade_on_evidence(&mut snapshot);
                let signals = &snapshot.pressure.as_ref().unwrap().signals;
                let minimum = format::duration(minimum);
                let expected = t!("provider.mssql.signal.compilation_waiting.context", minimum = &minimum);
                assert_eq!(signals[0].healthy.as_deref(), Some(expected.as_str()));
                assert_eq!(signals[0].label, t!("provider.mssql.signal.compilation_waiting", minimum = minimum));
                assert!(signals[1].healthy.is_none());
            });
        }
    }

    #[test]
    fn shared_scope_and_label_survive_language_changes_without_reading_prose() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.pressure = Some(Pressure {
            base: culprit_model::resources::Pressure {
                uptime_hours: Some(48.0),
                signals: vec![
                    Signal::new(
                        "compiles-per-batch",
                        culprit_model::message!(
                            "provider.mssql.signal.plans_compiled",
                            whole = culprit_model::i18n::MessageValue::keyword("server")
                        ),
                        4.0,
                        culprit_model::resources::SignalUnit::Percent,
                        SignalScope::SinceStartup,
                    ),
                    Signal::new(
                        "signal-wait",
                        culprit_model::message!("provider.mssql.signal.scheduling_share"),
                        4.0,
                        culprit_model::resources::SignalUnit::Percent,
                        SignalScope::SinceStartup,
                    ),
                ],
                ..Default::default()
            },
            ..Default::default()
        });
        for language in ["fr", "en", "de", "en"] {
            culprit_model::i18n::scope(language, || {
                grade_on_evidence(&mut snapshot);
                let signal = snapshot
                    .pressure
                    .as_ref()
                    .unwrap()
                    .signal(&culprit_model::MetricKey::from_static("compiles-per-batch"))
                    .unwrap();
                assert_eq!(signal.measurement_scope, Some(culprit_model::MeasurementScope::Server));
                assert_eq!(signal.scope, SignalScope::SinceStartup);
                assert_eq!(signal.status, SignalStatus::Info);
                assert_eq!(signal.label, t!("provider.mssql.signal.plans_compiled", whole = "server"));
                let signal = snapshot
                    .pressure
                    .as_ref()
                    .unwrap()
                    .signal(&culprit_model::MetricKey::from_static("signal-wait"))
                    .unwrap();
                assert_eq!(signal.label, t!("health.label.whole_server", label = t!("health.label.signal_wait")));
            });
        }
    }
    use culprit_model::snapshot_options::SnapshotOptions;

    fn azure(cpu: impl Fn(usize) -> f64) -> Snapshot {
        let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        {
            let server = &mut s.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlDatabase), owner).unwrap()
        };
        s.taken_at = "2026-10-11T11:00:00Z".into();
        s.options = Some(SnapshotOptions::default().with_window_minutes(60).unwrap());
        s.pressure = Some(Pressure {
            base: culprit_model::resources::Pressure { uptime_hours: Some(256.0), ..Default::default() },
            ..Default::default()
        });
        let start = parse_epoch_seconds("2026-10-11T10:00:15Z").unwrap();
        s.resources = (0..240)
            .map(|i| ResourceSample {
                measurement: None,
                data_io_accounting: culprit_model::resources::DataIoAccounting::Unknown,
                at: format::iso_from_epoch(start + i as f64 * 15.0),
                cpu_pct: Some(cpu(i)),
                data_io_pct: Some(0.0),
                log_write_pct: Some(0.0),
                workers_pct: Some(0.2),
                memory_pct: Some(20.0),
            })
            .collect();
        s
    }

    #[test]
    fn only_the_registered_tier_reader_can_grade_a_series_of_percentage_samples() {
        let series = azure(|_| 100.0);
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            if owner.id() == culprit_portable_roster::engine_ids::MSSQL {
                continue;
            }
            let mut snapshot = crate::analysis::waits::snapshot_with(owner.id());
            snapshot.taken_at.clone_from(&series.taken_at);
            snapshot.options.clone_from(&series.options);
            snapshot.resources.clone_from(&series.resources);
            snapshot.pressure = None;
            grade_on_evidence(&mut snapshot);
            assert!(snapshot.pressure.is_none(), "{:?} cannot apply the SQL Server timer", owner.id());
            assert_eq!(snapshot.resources.len(), series.resources.len());
        }
    }

    #[test]
    fn invalid_edge_percentages_cannot_claim_coverage_of_the_selected_window() {
        let mut snapshot = azure(|i| if !(5..235).contains(&i) { 101.0 } else { 99.0 });
        grade_on_evidence(&mut snapshot);
        let cpu =
            snapshot.pressure.as_ref().unwrap().signal(&culprit_model::MetricKey::from_static("cpu-use")).unwrap();
        assert_eq!(cpu.value, 99.0);
        assert_eq!(cpu.status, SignalStatus::Bad);
        assert_eq!(cpu.scope, SignalScope::LastHour);
    }

    #[test]
    fn an_idle_database_uses_measured_cpu_and_cannot_be_alarmed_by_its_wait_ratio() {
        let mut s = azure(|_| 2.47);
        s.pressure.as_mut().unwrap().signals = vec![
            Signal::new("signal-wait", "Waiting for CPU", 20.04, SignalUnit::Percent, SignalScope::SinceStartup)
                .graded("under 20%".into(), SignalThresholds::AtLeast { watch: 20.0, bad: 35.0 }),
            Signal::new("compiles-per-batch", "Plans compiled", 90.0, SignalUnit::Percent, SignalScope::SinceStartup)
                .graded("under 10%".into(), SignalThresholds::AtLeast { watch: 10.0, bad: 25.0 }),
        ];
        let r = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let p = r.snapshot.pressure.as_ref().unwrap();
        let cpu = p.signal(&culprit_model::MetricKey::from_static("cpu-use")).unwrap();
        assert!((cpu.value - 2.47).abs() < 1e-9);
        assert_eq!((cpu.status, cpu.scope), (SignalStatus::Good, SignalScope::Window));
        assert_eq!(p.signal(&culprit_model::MetricKey::from_static("signal-wait")).unwrap().status, SignalStatus::Info);
        assert!(
            p.signal(&culprit_model::MetricKey::from_static("compiles-per-batch")).is_none(),
            "never substitute another database's compile ratio"
        );
        assert!(!r.findings.iter().any(|f| f.check == "tier-limit"));
    }

    #[test]
    fn a_quiet_hour_keeps_its_measured_cpu_instead_of_displaying_zero() {
        let s = azure(|i| match i {
            0 => 3.86,
            1 => 0.91,
            2 => 0.57,
            3..=4 => 0.02,
            5..=12 => 0.01,
            _ => 0.0,
        });
        let r = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let cpu =
            r.snapshot.pressure.as_ref().unwrap().signal(&culprit_model::MetricKey::from_static("cpu-use")).unwrap();
        assert!((cpu.value - 0.02275).abs() < 1e-9);
        assert_eq!(cpu.status, SignalStatus::Good);
        assert_eq!(culprit_checks::views::dashboard::signal_value(cpu), "0.02%");
        assert!(cpu.healthy.as_ref().unwrap().contains("peak 3.86%"));
        assert!(!r.findings.iter().any(|f| f.check == "tier-limit"));
    }

    #[test]
    fn the_selected_window_changes_resource_values_and_only_real_sustained_pressure_warns() {
        let s = azure(|i| if i < 180 { 100.0 } else { 3.0 });
        let whole = {
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert_eq!(
            whole
                .snapshot
                .pressure
                .as_ref()
                .unwrap()
                .signal(&culprit_model::MetricKey::from_static("cpu-use"))
                .unwrap()
                .status,
            SignalStatus::Bad
        );
        assert!(whole.findings.iter().any(|f| f.id == "tier-limit:cpu" && f.severity == Severity::High));
        let mut unlabeled = s.clone();
        {
            let server = &mut unlabeled.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            server.set_platform_in(None, owner).unwrap()
        };
        let unlabeled = {
            let snapshot = unlabeled;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert_eq!(
            unlabeled
                .snapshot
                .pressure
                .as_ref()
                .unwrap()
                .signal(&culprit_model::MetricKey::from_static("cpu-use"))
                .unwrap()
                .status,
            SignalStatus::Bad,
            "saved resource samples and their findings must agree even without platform metadata"
        );
        let mut recent = s;
        recent.options = Some(SnapshotOptions::default().with_window_minutes(15).unwrap());
        let recent = {
            let snapshot = recent;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let cpu = recent
            .snapshot
            .pressure
            .as_ref()
            .unwrap()
            .signal(&culprit_model::MetricKey::from_static("cpu-use"))
            .unwrap();
        assert_eq!((cpu.value, cpu.status), (3.0, SignalStatus::Info));
        assert_eq!(recent.snapshot.resources.len(), 60);
        assert!(!recent.findings.iter().any(|f| f.check == "tier-limit"));
    }

    #[test]
    fn a_peak_sparse_points_or_missing_dimension_does_not_establish_sustained_pressure() {
        let mut s = azure(|i| if i == 0 { 100.0 } else { 2.0 });
        grade_on_evidence(&mut s);
        assert_eq!(
            s.pressure.as_ref().unwrap().signal(&culprit_model::MetricKey::from_static("cpu-use")).unwrap().status,
            SignalStatus::Good
        );
        s.resources = s.resources.into_iter().step_by(12).collect();
        for x in &mut s.resources {
            x.cpu_pct = Some(100.0);
        }
        grade_on_evidence(&mut s);
        assert_eq!(
            s.pressure.as_ref().unwrap().signal(&culprit_model::MetricKey::from_static("cpu-use")).unwrap().status,
            SignalStatus::Info
        );
        assert!(super::super::tier_limit(&s).is_empty());
        let mut s = azure(|_| 100.0);
        for x in s.resources.iter_mut().skip(8) {
            x.cpu_pct = None;
        }
        grade_on_evidence(&mut s);
        assert_eq!(
            s.pressure.as_ref().unwrap().signal(&culprit_model::MetricKey::from_static("cpu-use")).unwrap().status,
            SignalStatus::Info
        );
        assert!(super::super::tier_limit(&s).is_empty());
    }

    #[test]
    fn a_long_selection_does_not_relabel_one_hour_of_samples_as_a_week() {
        let mut s = azure(|_| 3.0);
        s.options = Some(SnapshotOptions::default().with_window_minutes(7 * 1440).unwrap());
        grade_on_evidence(&mut s);
        let cpu = s.pressure.as_ref().unwrap().signal(&culprit_model::MetricKey::from_static("cpu-use")).unwrap();
        assert_eq!(cpu.scope, SignalScope::LastHour);
        assert!(cpu.healthy.as_ref().unwrap().contains("60 minutes of resource samples available"));
    }

    /// The wording matrix exercises every counter at each display scope. The original owner
    /// records that scope and label first. Give each additional example to an actual supplier
    /// of that counter, preserving the recorded scope exactly as on a restored reading.
    fn evaluate_scope_examples(snapshot: &mut Snapshot, evaluate: fn(&mut Snapshot)) {
        let source = crate::analysis::test_engine_access(snapshot).profile();
        evaluate(snapshot);
        let roster = culprit_portable_roster::builtin_roster();
        let mut suppliers = std::collections::HashMap::new();
        let pressure = snapshot.pressure.as_mut().unwrap();
        let uptime = pressure.uptime_hours;
        for signal in &mut pressure.signals {
            if source.signal_rule(&signal.key).is_some()
                || signal.key == culprit_model::resources::signal_id::CONNECTIONS
            {
                continue;
            }
            let owner = roster
                .engines()
                .find(|owner| owner.spec().signal_rule(&signal.key).is_some())
                .unwrap_or_else(|| panic!("no supplier for {:?}", signal.key));
            let registered = suppliers.entry(owner.id()).or_insert_with(|| {
                let mut sample = crate::analysis::waits::snapshot_with(owner.id());
                sample.resources.clear();
                sample
            });
            assert!(signal.measurement_scope.is_some());
            let readings = registered.pressure.get_or_insert_with(Pressure::default);
            readings.uptime_hours = uptime;
            let mut example = signal.clone();
            if owner.spec().signal_rule(&example.key).is_some_and(|rule| rule.watch_nonzero_now) {
                // Keep the fixture's display label but grade only the supplier's own database queue.
                example.measurement_scope = Some(culprit_model::MeasurementScope::Database);
            }
            readings.signals = vec![example];
            evaluate(registered);
            let evaluated = &mut registered.pressure.as_mut().unwrap().signals;
            assert_eq!(evaluated.len(), 1);
            *signal = evaluated.pop().unwrap();
        }
    }

    #[test]
    fn historical_ratios_sizes_and_peaks_are_context_even_after_a_long_uptime() {
        for engine in [
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::MYSQL,
        ] {
            let mut s = crate::analysis::waits::snapshot_with(engine.clone());
            let keys = [
                "signal-wait",
                "cache-hit",
                "buffer-pool-hit",
                "page-life",
                "tmp-disk-tables",
                "temp-bytes",
                "deadlocks",
                "rollbacks",
                "row-lock-avg",
                "max-used-connections",
                "checkpoints-requested",
                "new-connections",
                "session-length",
                "sessions-abandoned",
                "pooled-reuse",
                "thread-cache-misses",
                "version-store",
                "history-length",
                "threadpool-waits",
                "compiles-per-batch",
            ];
            s.pressure = Some(Pressure {
                base: culprit_model::resources::Pressure {
                    uptime_hours: Some(256.0),
                    signals: keys
                        .iter()
                        .map(|key| {
                            Signal::new(key, *key, 99.0, SignalUnit::Percent, SignalScope::SinceStartup)
                                .graded("bad".into(), SignalThresholds::AtLeast { watch: 1.0, bad: 2.0 })
                        })
                        .collect(),
                    ..Default::default()
                },
                ..Default::default()
            });
            evaluate_scope_examples(&mut s, grade_on_evidence);
            assert!(s.pressure.unwrap().signals.iter().all(|s| s.status == SignalStatus::Info), "{engine}");
        }
    }

    /// Each signal's key, label, status and what healthy looks like, a line each.
    fn told(s: &Snapshot) -> String {
        let p = s.pressure.as_ref().unwrap();
        p.signals
            .iter()
            .map(|s| format!("{} | {} | {:?} | {}", s.key, s.label, s.status, s.healthy.as_deref().unwrap_or("-")))
            .collect::<Vec<_>>()
            .join("\n")
    }

    // What the graded signals say, word for word: their words come from locales/en.json, and moving them there must not
    // change a word of English.
    #[test]
    fn health_counters_say_what_they_said() {
        const KEYS: [&str; 25] = [
            "signal-wait",
            "cache-hit",
            "buffer-pool-hit",
            "page-life",
            "tmp-disk-tables",
            "temp-bytes",
            "deadlocks",
            "rollbacks",
            "row-lock-avg",
            "max-used-connections",
            "checkpoints-requested",
            "new-connections",
            "session-length",
            "sessions-abandoned",
            "pooled-reuse",
            "thread-cache-misses",
            "version-store",
            "history-length",
            "threadpool-waits",
            "compiles-per-batch",
            "batch-requests",
            "connections",
            "threadpool-waiting",
            "memory-grants-pending",
            "oldest-transaction",
        ];
        let mut out = Vec::new();
        for engine in [
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::MYSQL,
            culprit_portable_roster::engine_ids::YUGABYTE,
        ] {
            let mut s = crate::analysis::waits::snapshot_with(engine.clone());
            let label = crate::analysis::test_access(&engine).profile().label();
            s.options = None;
            s.resources.clear();
            s.pressure = Some(Pressure {
                base: culprit_model::resources::Pressure {
                    uptime_hours: Some(256.0),
                    signals: KEYS
                        .iter()
                        .map(|key| {
                            // The provider declares an already scoped label without requiring anyone to read its words.
                            let label = match *key {
                                "batch-requests" => "Batch requests (whole server)".to_string(),
                                "connections" => "Connections (whole instance)".to_string(),
                                _ => format!("Label of {key}"),
                            };
                            let scope = if matches!(*key, "threadpool-waiting" | "memory-grants-pending") {
                                SignalScope::Now
                            } else {
                                SignalScope::SinceStartup
                            };
                            let mut signal = Signal::new(key, &label, 3.0, SignalUnit::Count, scope);
                            if matches!(*key, "batch-requests" | "connections") {
                                signal.measurement_scope = Some(culprit_model::MeasurementScope::Server);
                            }
                            signal
                        })
                        .collect(),
                    ..Default::default()
                },
                ..Default::default()
            });
            evaluate_scope_examples(&mut s, grade_on_evidence);
            out.push(format!("{label}:\n{}", told(&s)));
            // A queue empty when the scan ran, and a cleanup holder no finding is about.
            for sig in &mut s.pressure.as_mut().unwrap().signals {
                if sig.key == "memory-grants-pending" {
                    sig.value = 0.0;
                }
            }
            evaluate_scope_examples(&mut s, |s| grade_findings(s, &[]));
            out.push(format!("{label}, graded on no findings:\n{}", told(&s)));
        }
        // Azure SQL Database's resource samples: sustained, measured, sparse, and without a selected window.
        let mut s = azure(|i| if i < 60 { 100.0 } else { 3.0 });
        grade_on_evidence(&mut s);
        out.push(format!("azure:\n{}", told(&s)));
        let mut s = azure(|_| 50.0);
        s.resources = s.resources.into_iter().step_by(12).collect();
        grade_on_evidence(&mut s);
        out.push(format!("azure, sparse:\n{}", told(&s)));
        let mut s = azure(|_| 0.004);
        s.options = None;
        grade_on_evidence(&mut s);
        out.push(format!("azure, no window:\n{}", told(&s)));
        let mut s = azure(|_| 3.0);
        s.options = Some(SnapshotOptions::default().with_window_minutes(7 * 1440).unwrap());
        grade_on_evidence(&mut s);
        out.push(format!("azure, a week selected:\n{}", told(&s)));
        let actual = out.join("\n\n");
        assert!(actual == HEALTH_WORDS, "said:\n{actual}\n\nwhere the English was:\n{HEALTH_WORDS}");
    }

    const HEALTH_WORDS: &str = r#"SQL Server:
signal-wait | Scheduling share of recorded waits (whole server) | Info | The share of recorded waiting spent ready to run, before a worker was scheduled. This is not CPU utilization and alone does not establish CPU pressure.
cache-hit | Label of cache-hit | Info | Reads served by PostgreSQL's shared_buffers; misses may be served by the operating system cache. The ratio alone does not establish slow storage or a memory shortage.
buffer-pool-hit | Label of buffer-pool-hit | Info | The share of reads served by InnoDB's buffer pool across the whole server. A miss ratio alone does not establish a memory shortage in this database.
page-life | Page life expectancy (whole server) | Info | A server cache counter at the scan's instant. There is no universal healthy number of seconds; cache size, workload and measured I/O matter.
tmp-disk-tables | Label of tmp-disk-tables | Info | The share of internal temporary tables written to disk across the whole server. Table sizes and the statements' measured cost determine whether this needs work.
temp-bytes | Label of temp-bytes | Info | Temporary data written by this database over its statistics period. This amount alone does not establish a performance problem; the findings identify costly spills.
deadlocks | Label of deadlocks | Info | A count over the statistics period, not deadlocks happening now. The deadlock finding uses the amount and period recorded.
rollbacks | Label of rollbacks | Info | Rollbacks can be deliberate application behavior. This historical share alone does not establish failed requests.
row-lock-avg | Label of row-lock-avg | Info | An average across the whole server's recorded row-lock waits, not a current wait. The lock findings use the amount of waiting too.
max-used-connections | Label of max-used-connections | Info | The busiest moment since these counters started, compared with today's limit. This does not establish a connection shortage now.
checkpoints-requested | Label of checkpoints-requested | Info | Requested checkpoints include WAL-triggered checkpoints, manual CHECKPOINT, backups and CREATE DATABASE. This shared historical ratio does not identify their cause or establish current write pressure.
new-connections | New connections (whole server) | Info | The historical rate of new connections. A busy application can use a pool and still open connections; the rate alone does not prove pooling is missing.
session-length | Label of session-length | Info | Average session lifetime over the statistics period. Session length alone does not measure connection overhead or request latency.
sessions-abandoned | Label of sessions-abandoned | Info | The share of sessions that ended through a lost client connection over the statistics period, not sessions failing now.
pooled-reuse | Connections served from a pool (whole server) | Info | SQL Server's recorded connection resets compared with new logins, across the server. Some pools reuse a connection without resetting it, so this does not prove whether the application pools connections.
thread-cache-misses | Label of thread-cache-misses | Info | The share of connections needing a new server thread across the whole server. This does not measure application connection pooling or its cost.
version-store | Label of version-store | Info | Space occupied by row versions now. Keeping versions is normal; the amount alone does not establish a problem. Long transactions and storage pressure need their own evidence.
history-length | Label of history-length | Info | Committed undo logs awaiting purge across the whole server. This is not a count of rows, and a large value alone does not establish a purge problem in this database.
threadpool-waits | Label of threadpool-waits (whole server) | Info | Average worker wait time over the counters' history; this does not establish a worker shortage now. The worker finding checks the amount and the database's own evidence.
compiles-per-batch | Plans compiled (whole server) | Info | New plan compilations compared with batches across the server. Compilation is normal; the ratio alone does not establish pressure in this database.
batch-requests | Batch requests (whole server) | Info | -
connections | Connections (whole instance) | Info | -
threadpool-waiting | Label of threadpool-waiting | Watch | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
memory-grants-pending | Label of memory-grants-pending | Watch | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
oldest-transaction | Label of oldest-transaction | Info | -

SQL Server, graded on no findings:
signal-wait | Scheduling share of recorded waits (whole server) | Info | The share of recorded waiting spent ready to run, before a worker was scheduled. This is not CPU utilization and alone does not establish CPU pressure.
cache-hit | Label of cache-hit | Info | Reads served by PostgreSQL's shared_buffers; misses may be served by the operating system cache. The ratio alone does not establish slow storage or a memory shortage.
buffer-pool-hit | Label of buffer-pool-hit | Info | The share of reads served by InnoDB's buffer pool across the whole server. A miss ratio alone does not establish a memory shortage in this database.
page-life | Page life expectancy (whole server) | Info | A server cache counter at the scan's instant. There is no universal healthy number of seconds; cache size, workload and measured I/O matter.
tmp-disk-tables | Label of tmp-disk-tables | Info | The share of internal temporary tables written to disk across the whole server. Table sizes and the statements' measured cost determine whether this needs work.
temp-bytes | Label of temp-bytes | Info | Temporary data written by this database over its statistics period. This amount alone does not establish a performance problem; the findings identify costly spills.
deadlocks | Label of deadlocks | Info | A count over the statistics period, not deadlocks happening now. The deadlock finding uses the amount and period recorded.
rollbacks | Label of rollbacks | Info | Rollbacks can be deliberate application behavior. This historical share alone does not establish failed requests.
row-lock-avg | Label of row-lock-avg | Info | An average across the whole server's recorded row-lock waits, not a current wait. The lock findings use the amount of waiting too.
max-used-connections | Label of max-used-connections | Info | The busiest moment since these counters started, compared with today's limit. This does not establish a connection shortage now.
checkpoints-requested | Label of checkpoints-requested | Info | Requested checkpoints include WAL-triggered checkpoints, manual CHECKPOINT, backups and CREATE DATABASE. This shared historical ratio does not identify their cause or establish current write pressure.
new-connections | New connections (whole server) | Info | The historical rate of new connections. A busy application can use a pool and still open connections; the rate alone does not prove pooling is missing.
session-length | Label of session-length | Info | Average session lifetime over the statistics period. Session length alone does not measure connection overhead or request latency.
sessions-abandoned | Label of sessions-abandoned | Info | The share of sessions that ended through a lost client connection over the statistics period, not sessions failing now.
pooled-reuse | Connections served from a pool (whole server) | Info | SQL Server's recorded connection resets compared with new logins, across the server. Some pools reuse a connection without resetting it, so this does not prove whether the application pools connections.
thread-cache-misses | Label of thread-cache-misses | Info | The share of connections needing a new server thread across the whole server. This does not measure application connection pooling or its cost.
version-store | Label of version-store | Info | Space occupied by row versions now. Keeping versions is normal; the amount alone does not establish a problem. Long transactions and storage pressure need their own evidence.
history-length | Label of history-length | Info | Committed undo logs awaiting purge across the whole server. This is not a count of rows, and a large value alone does not establish a purge problem in this database.
threadpool-waits | Label of threadpool-waits (whole server) | Info | Average worker wait time over the counters' history; this does not establish a worker shortage now. The worker finding checks the amount and the database's own evidence.
compiles-per-batch | Plans compiled (whole server) | Info | New plan compilations compared with batches across the server. Compilation is normal; the ratio alone does not establish pressure in this database.
batch-requests | Batch requests (whole server) | Info | -
connections | Connections (whole instance) | Info | -
threadpool-waiting | Label of threadpool-waiting | Info | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
memory-grants-pending | Label of memory-grants-pending | Good | No requests in this queue when the scan ran. Historical waits are reported separately.
oldest-transaction | Label of oldest-transaction | Info | A cleanup holder observed at the scan's instant; no long-held-cleanup finding is supported by this scan.

PostgreSQL:
signal-wait | Scheduling share of recorded waits | Info | The share of recorded waiting spent ready to run, before a worker was scheduled. This is not CPU utilization and alone does not establish CPU pressure.
cache-hit | Label of cache-hit | Info | Reads served by PostgreSQL's shared_buffers; misses may be served by the operating system cache. The ratio alone does not establish slow storage or a memory shortage.
buffer-pool-hit | Label of buffer-pool-hit | Info | The share of reads served by InnoDB's buffer pool across the whole server. A miss ratio alone does not establish a memory shortage in this database.
page-life | Label of page-life | Info | A server cache counter at the scan's instant. There is no universal healthy number of seconds; cache size, workload and measured I/O matter.
tmp-disk-tables | Label of tmp-disk-tables | Info | The share of internal temporary tables written to disk across the whole server. Table sizes and the statements' measured cost determine whether this needs work.
temp-bytes | Label of temp-bytes | Info | Temporary data written by this database over its statistics period. This amount alone does not establish a performance problem; the findings identify costly spills.
deadlocks | Label of deadlocks | Info | A count over the statistics period, not deadlocks happening now. The deadlock finding uses the amount and period recorded.
rollbacks | Label of rollbacks | Info | Rollbacks can be deliberate application behavior. This historical share alone does not establish failed requests.
row-lock-avg | Label of row-lock-avg | Info | An average across the whole server's recorded row-lock waits, not a current wait. The lock findings use the amount of waiting too.
max-used-connections | Label of max-used-connections | Info | The busiest moment since these counters started, compared with today's limit. This does not establish a connection shortage now.
checkpoints-requested | Label of checkpoints-requested (whole server) | Info | Requested checkpoints include WAL-triggered checkpoints, manual CHECKPOINT, backups and CREATE DATABASE. This shared historical ratio does not identify their cause or establish current write pressure.
new-connections | Label of new-connections | Info | The historical rate of new connections. A busy application can use a pool and still open connections; the rate alone does not prove pooling is missing.
session-length | Label of session-length | Info | Average session lifetime over the statistics period. Session length alone does not measure connection overhead or request latency.
sessions-abandoned | Label of sessions-abandoned | Info | The share of sessions that ended through a lost client connection over the statistics period, not sessions failing now.
pooled-reuse | Label of pooled-reuse | Info | SQL Server's recorded connection resets compared with new logins, across the server. Some pools reuse a connection without resetting it, so this does not prove whether the application pools connections.
thread-cache-misses | Label of thread-cache-misses | Info | The share of connections needing a new server thread across the whole server. This does not measure application connection pooling or its cost.
version-store | Label of version-store | Info | Space occupied by row versions now. Keeping versions is normal; the amount alone does not establish a problem. Long transactions and storage pressure need their own evidence.
history-length | Label of history-length | Info | Committed undo logs awaiting purge across the whole server. This is not a count of rows, and a large value alone does not establish a purge problem in this database.
threadpool-waits | Label of threadpool-waits | Info | Average worker wait time over the counters' history; this does not establish a worker shortage now. The worker finding checks the amount and the database's own evidence.
compiles-per-batch | Label of compiles-per-batch | Info | New plan compilations compared with batches across the server. Compilation is normal; the ratio alone does not establish pressure in this database.
batch-requests | Batch requests (whole server) | Info | -
connections | Connections (whole instance) | Info | -
threadpool-waiting | Label of threadpool-waiting | Watch | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
memory-grants-pending | Label of memory-grants-pending | Watch | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
oldest-transaction | Label of oldest-transaction | Info | -

PostgreSQL, graded on no findings:
signal-wait | Scheduling share of recorded waits | Info | The share of recorded waiting spent ready to run, before a worker was scheduled. This is not CPU utilization and alone does not establish CPU pressure.
cache-hit | Label of cache-hit | Info | Reads served by PostgreSQL's shared_buffers; misses may be served by the operating system cache. The ratio alone does not establish slow storage or a memory shortage.
buffer-pool-hit | Label of buffer-pool-hit | Info | The share of reads served by InnoDB's buffer pool across the whole server. A miss ratio alone does not establish a memory shortage in this database.
page-life | Label of page-life | Info | A server cache counter at the scan's instant. There is no universal healthy number of seconds; cache size, workload and measured I/O matter.
tmp-disk-tables | Label of tmp-disk-tables | Info | The share of internal temporary tables written to disk across the whole server. Table sizes and the statements' measured cost determine whether this needs work.
temp-bytes | Label of temp-bytes | Info | Temporary data written by this database over its statistics period. This amount alone does not establish a performance problem; the findings identify costly spills.
deadlocks | Label of deadlocks | Info | A count over the statistics period, not deadlocks happening now. The deadlock finding uses the amount and period recorded.
rollbacks | Label of rollbacks | Info | Rollbacks can be deliberate application behavior. This historical share alone does not establish failed requests.
row-lock-avg | Label of row-lock-avg | Info | An average across the whole server's recorded row-lock waits, not a current wait. The lock findings use the amount of waiting too.
max-used-connections | Label of max-used-connections | Info | The busiest moment since these counters started, compared with today's limit. This does not establish a connection shortage now.
checkpoints-requested | Label of checkpoints-requested (whole server) | Info | Requested checkpoints include WAL-triggered checkpoints, manual CHECKPOINT, backups and CREATE DATABASE. This shared historical ratio does not identify their cause or establish current write pressure.
new-connections | Label of new-connections | Info | The historical rate of new connections. A busy application can use a pool and still open connections; the rate alone does not prove pooling is missing.
session-length | Label of session-length | Info | Average session lifetime over the statistics period. Session length alone does not measure connection overhead or request latency.
sessions-abandoned | Label of sessions-abandoned | Info | The share of sessions that ended through a lost client connection over the statistics period, not sessions failing now.
pooled-reuse | Label of pooled-reuse | Info | SQL Server's recorded connection resets compared with new logins, across the server. Some pools reuse a connection without resetting it, so this does not prove whether the application pools connections.
thread-cache-misses | Label of thread-cache-misses | Info | The share of connections needing a new server thread across the whole server. This does not measure application connection pooling or its cost.
version-store | Label of version-store | Info | Space occupied by row versions now. Keeping versions is normal; the amount alone does not establish a problem. Long transactions and storage pressure need their own evidence.
history-length | Label of history-length | Info | Committed undo logs awaiting purge across the whole server. This is not a count of rows, and a large value alone does not establish a purge problem in this database.
threadpool-waits | Label of threadpool-waits | Info | Average worker wait time over the counters' history; this does not establish a worker shortage now. The worker finding checks the amount and the database's own evidence.
compiles-per-batch | Label of compiles-per-batch | Info | New plan compilations compared with batches across the server. Compilation is normal; the ratio alone does not establish pressure in this database.
batch-requests | Batch requests (whole server) | Info | -
connections | Connections (whole instance) | Info | -
threadpool-waiting | Label of threadpool-waiting | Info | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
memory-grants-pending | Label of memory-grants-pending | Good | No requests in this queue when the scan ran. Historical waits are reported separately.
oldest-transaction | Label of oldest-transaction | Info | A cleanup holder observed at the scan's instant; no long-held-cleanup finding is supported by this scan.

MySQL:
signal-wait | Scheduling share of recorded waits (whole server) | Info | The share of recorded waiting spent ready to run, before a worker was scheduled. This is not CPU utilization and alone does not establish CPU pressure.
cache-hit | Label of cache-hit (whole server) | Info | Reads served by PostgreSQL's shared_buffers; misses may be served by the operating system cache. The ratio alone does not establish slow storage or a memory shortage.
buffer-pool-hit | Label of buffer-pool-hit (whole server) | Info | The share of reads served by InnoDB's buffer pool across the whole server. A miss ratio alone does not establish a memory shortage in this database.
page-life | Label of page-life (whole server) | Info | A server cache counter at the scan's instant. There is no universal healthy number of seconds; cache size, workload and measured I/O matter.
tmp-disk-tables | Label of tmp-disk-tables (whole server) | Info | The share of internal temporary tables written to disk across the whole server. Table sizes and the statements' measured cost determine whether this needs work.
temp-bytes | Label of temp-bytes (whole server) | Info | Temporary data written by this database over its statistics period. This amount alone does not establish a performance problem; the findings identify costly spills.
deadlocks | Label of deadlocks (whole server) | Info | A count over the statistics period, not deadlocks happening now. The deadlock finding uses the amount and period recorded.
rollbacks | Label of rollbacks (whole server) | Info | Rollbacks can be deliberate application behavior. This historical share alone does not establish failed requests.
row-lock-avg | Label of row-lock-avg (whole server) | Info | An average across the whole server's recorded row-lock waits, not a current wait. The lock findings use the amount of waiting too.
max-used-connections | Label of max-used-connections (whole server) | Info | The busiest moment since these counters started, compared with today's limit. This does not establish a connection shortage now.
checkpoints-requested | Label of checkpoints-requested (whole server) | Info | Requested checkpoints include WAL-triggered checkpoints, manual CHECKPOINT, backups and CREATE DATABASE. This shared historical ratio does not identify their cause or establish current write pressure.
new-connections | Label of new-connections (whole server) | Info | The historical rate of new connections. A busy application can use a pool and still open connections; the rate alone does not prove pooling is missing.
session-length | Label of session-length (whole server) | Info | Average session lifetime over the statistics period. Session length alone does not measure connection overhead or request latency.
sessions-abandoned | Label of sessions-abandoned (whole server) | Info | The share of sessions that ended through a lost client connection over the statistics period, not sessions failing now.
pooled-reuse | Label of pooled-reuse (whole server) | Info | SQL Server's recorded connection resets compared with new logins, across the server. Some pools reuse a connection without resetting it, so this does not prove whether the application pools connections.
thread-cache-misses | Label of thread-cache-misses (whole server) | Info | The share of connections needing a new server thread across the whole server. This does not measure application connection pooling or its cost.
version-store | Label of version-store (whole server) | Info | Space occupied by row versions now. Keeping versions is normal; the amount alone does not establish a problem. Long transactions and storage pressure need their own evidence.
history-length | Undo logs not yet purged (whole server) | Info | Committed undo logs awaiting purge across the whole server. This is not a count of rows, and a large value alone does not establish a purge problem in this database.
threadpool-waits | Label of threadpool-waits (whole server) | Info | Average worker wait time over the counters' history; this does not establish a worker shortage now. The worker finding checks the amount and the database's own evidence.
compiles-per-batch | Label of compiles-per-batch (whole server) | Info | New plan compilations compared with batches across the server. Compilation is normal; the ratio alone does not establish pressure in this database.
batch-requests | Batch requests (whole server) | Info | -
connections | Connections (whole instance) | Info | -
threadpool-waiting | Label of threadpool-waiting (whole server) | Watch | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
memory-grants-pending | Label of memory-grants-pending (whole server) | Watch | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
oldest-transaction | Label of oldest-transaction | Info | -

MySQL, graded on no findings:
signal-wait | Scheduling share of recorded waits (whole server) | Info | The share of recorded waiting spent ready to run, before a worker was scheduled. This is not CPU utilization and alone does not establish CPU pressure.
cache-hit | Label of cache-hit (whole server) | Info | Reads served by PostgreSQL's shared_buffers; misses may be served by the operating system cache. The ratio alone does not establish slow storage or a memory shortage.
buffer-pool-hit | Label of buffer-pool-hit (whole server) | Info | The share of reads served by InnoDB's buffer pool across the whole server. A miss ratio alone does not establish a memory shortage in this database.
page-life | Label of page-life (whole server) | Info | A server cache counter at the scan's instant. There is no universal healthy number of seconds; cache size, workload and measured I/O matter.
tmp-disk-tables | Label of tmp-disk-tables (whole server) | Info | The share of internal temporary tables written to disk across the whole server. Table sizes and the statements' measured cost determine whether this needs work.
temp-bytes | Label of temp-bytes (whole server) | Info | Temporary data written by this database over its statistics period. This amount alone does not establish a performance problem; the findings identify costly spills.
deadlocks | Label of deadlocks (whole server) | Info | A count over the statistics period, not deadlocks happening now. The deadlock finding uses the amount and period recorded.
rollbacks | Label of rollbacks (whole server) | Info | Rollbacks can be deliberate application behavior. This historical share alone does not establish failed requests.
row-lock-avg | Label of row-lock-avg (whole server) | Info | An average across the whole server's recorded row-lock waits, not a current wait. The lock findings use the amount of waiting too.
max-used-connections | Label of max-used-connections (whole server) | Info | The busiest moment since these counters started, compared with today's limit. This does not establish a connection shortage now.
checkpoints-requested | Label of checkpoints-requested (whole server) | Info | Requested checkpoints include WAL-triggered checkpoints, manual CHECKPOINT, backups and CREATE DATABASE. This shared historical ratio does not identify their cause or establish current write pressure.
new-connections | Label of new-connections (whole server) | Info | The historical rate of new connections. A busy application can use a pool and still open connections; the rate alone does not prove pooling is missing.
session-length | Label of session-length (whole server) | Info | Average session lifetime over the statistics period. Session length alone does not measure connection overhead or request latency.
sessions-abandoned | Label of sessions-abandoned (whole server) | Info | The share of sessions that ended through a lost client connection over the statistics period, not sessions failing now.
pooled-reuse | Label of pooled-reuse (whole server) | Info | SQL Server's recorded connection resets compared with new logins, across the server. Some pools reuse a connection without resetting it, so this does not prove whether the application pools connections.
thread-cache-misses | Label of thread-cache-misses (whole server) | Info | The share of connections needing a new server thread across the whole server. This does not measure application connection pooling or its cost.
version-store | Label of version-store (whole server) | Info | Space occupied by row versions now. Keeping versions is normal; the amount alone does not establish a problem. Long transactions and storage pressure need their own evidence.
history-length | Undo logs not yet purged (whole server) | Info | Committed undo logs awaiting purge across the whole server. This is not a count of rows, and a large value alone does not establish a purge problem in this database.
threadpool-waits | Label of threadpool-waits (whole server) | Info | Average worker wait time over the counters' history; this does not establish a worker shortage now. The worker finding checks the amount and the database's own evidence.
compiles-per-batch | Label of compiles-per-batch (whole server) | Info | New plan compilations compared with batches across the server. Compilation is normal; the ratio alone does not establish pressure in this database.
batch-requests | Batch requests (whole server) | Info | -
connections | Connections (whole instance) | Info | -
threadpool-waiting | Label of threadpool-waiting (whole server) | Info | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
memory-grants-pending | Label of memory-grants-pending (whole server) | Good | No requests in this queue when the scan ran. Historical waits are reported separately.
oldest-transaction | Label of oldest-transaction | Info | A cleanup holder observed at the scan's instant; no long-held-cleanup finding is supported by this scan.

YugabyteDB:
signal-wait | Scheduling share of recorded waits (whole server) | Info | The share of recorded waiting spent ready to run, before a worker was scheduled. This is not CPU utilization and alone does not establish CPU pressure.
cache-hit | Label of cache-hit (whole server) | Info | Reads served by PostgreSQL's shared_buffers; misses may be served by the operating system cache. The ratio alone does not establish slow storage or a memory shortage.
buffer-pool-hit | Label of buffer-pool-hit (whole server) | Info | The share of reads served by InnoDB's buffer pool across the whole server. A miss ratio alone does not establish a memory shortage in this database.
page-life | Label of page-life (whole server) | Info | A server cache counter at the scan's instant. There is no universal healthy number of seconds; cache size, workload and measured I/O matter.
tmp-disk-tables | Label of tmp-disk-tables (whole server) | Info | The share of internal temporary tables written to disk across the whole server. Table sizes and the statements' measured cost determine whether this needs work.
temp-bytes | Label of temp-bytes (whole server) | Info | Temporary data written by this database over its statistics period. This amount alone does not establish a performance problem; the findings identify costly spills.
deadlocks | Label of deadlocks (whole server) | Info | A count over the statistics period, not deadlocks happening now. The deadlock finding uses the amount and period recorded.
rollbacks | Label of rollbacks (whole server) | Info | Rollbacks can be deliberate application behavior. This historical share alone does not establish failed requests.
row-lock-avg | Label of row-lock-avg (whole server) | Info | An average across the whole server's recorded row-lock waits, not a current wait. The lock findings use the amount of waiting too.
max-used-connections | Label of max-used-connections (whole server) | Info | The busiest moment since these counters started, compared with today's limit. This does not establish a connection shortage now.
checkpoints-requested | Label of checkpoints-requested (whole server) | Info | Requested checkpoints include WAL-triggered checkpoints, manual CHECKPOINT, backups and CREATE DATABASE. This shared historical ratio does not identify their cause or establish current write pressure.
new-connections | Label of new-connections (whole server) | Info | The historical rate of new connections. A busy application can use a pool and still open connections; the rate alone does not prove pooling is missing.
session-length | Label of session-length (whole server) | Info | Average session lifetime over the statistics period. Session length alone does not measure connection overhead or request latency.
sessions-abandoned | Label of sessions-abandoned (whole server) | Info | The share of sessions that ended through a lost client connection over the statistics period, not sessions failing now.
pooled-reuse | Label of pooled-reuse (whole server) | Info | SQL Server's recorded connection resets compared with new logins, across the server. Some pools reuse a connection without resetting it, so this does not prove whether the application pools connections.
thread-cache-misses | Label of thread-cache-misses (whole server) | Info | The share of connections needing a new server thread across the whole server. This does not measure application connection pooling or its cost.
version-store | Label of version-store (whole server) | Info | Space occupied by row versions now. Keeping versions is normal; the amount alone does not establish a problem. Long transactions and storage pressure need their own evidence.
history-length | Label of history-length (whole server) | Info | Committed undo logs awaiting purge across the whole server. This is not a count of rows, and a large value alone does not establish a purge problem in this database.
threadpool-waits | Label of threadpool-waits (whole server) | Info | Average worker wait time over the counters' history; this does not establish a worker shortage now. The worker finding checks the amount and the database's own evidence.
compiles-per-batch | Label of compiles-per-batch (whole server) | Info | New plan compilations compared with batches across the server. Compilation is normal; the ratio alone does not establish pressure in this database.
batch-requests | Batch requests (whole server) | Info | -
connections | Connections (whole instance) | Info | -
threadpool-waiting | Label of threadpool-waiting (whole server) | Watch | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
memory-grants-pending | Label of memory-grants-pending (whole server) | Watch | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
oldest-transaction | Label of oldest-transaction | Info | -

YugabyteDB, graded on no findings:
signal-wait | Scheduling share of recorded waits (whole server) | Info | The share of recorded waiting spent ready to run, before a worker was scheduled. This is not CPU utilization and alone does not establish CPU pressure.
cache-hit | Label of cache-hit (whole server) | Info | Reads served by PostgreSQL's shared_buffers; misses may be served by the operating system cache. The ratio alone does not establish slow storage or a memory shortage.
buffer-pool-hit | Label of buffer-pool-hit (whole server) | Info | The share of reads served by InnoDB's buffer pool across the whole server. A miss ratio alone does not establish a memory shortage in this database.
page-life | Label of page-life (whole server) | Info | A server cache counter at the scan's instant. There is no universal healthy number of seconds; cache size, workload and measured I/O matter.
tmp-disk-tables | Label of tmp-disk-tables (whole server) | Info | The share of internal temporary tables written to disk across the whole server. Table sizes and the statements' measured cost determine whether this needs work.
temp-bytes | Label of temp-bytes (whole server) | Info | Temporary data written by this database over its statistics period. This amount alone does not establish a performance problem; the findings identify costly spills.
deadlocks | Label of deadlocks (whole server) | Info | A count over the statistics period, not deadlocks happening now. The deadlock finding uses the amount and period recorded.
rollbacks | Label of rollbacks (whole server) | Info | Rollbacks can be deliberate application behavior. This historical share alone does not establish failed requests.
row-lock-avg | Label of row-lock-avg (whole server) | Info | An average across the whole server's recorded row-lock waits, not a current wait. The lock findings use the amount of waiting too.
max-used-connections | Label of max-used-connections (whole server) | Info | The busiest moment since these counters started, compared with today's limit. This does not establish a connection shortage now.
checkpoints-requested | Label of checkpoints-requested (whole server) | Info | Requested checkpoints include WAL-triggered checkpoints, manual CHECKPOINT, backups and CREATE DATABASE. This shared historical ratio does not identify their cause or establish current write pressure.
new-connections | Label of new-connections (whole server) | Info | The historical rate of new connections. A busy application can use a pool and still open connections; the rate alone does not prove pooling is missing.
session-length | Label of session-length (whole server) | Info | Average session lifetime over the statistics period. Session length alone does not measure connection overhead or request latency.
sessions-abandoned | Label of sessions-abandoned (whole server) | Info | The share of sessions that ended through a lost client connection over the statistics period, not sessions failing now.
pooled-reuse | Label of pooled-reuse (whole server) | Info | SQL Server's recorded connection resets compared with new logins, across the server. Some pools reuse a connection without resetting it, so this does not prove whether the application pools connections.
thread-cache-misses | Label of thread-cache-misses (whole server) | Info | The share of connections needing a new server thread across the whole server. This does not measure application connection pooling or its cost.
version-store | Label of version-store (whole server) | Info | Space occupied by row versions now. Keeping versions is normal; the amount alone does not establish a problem. Long transactions and storage pressure need their own evidence.
history-length | Label of history-length (whole server) | Info | Committed undo logs awaiting purge across the whole server. This is not a count of rows, and a large value alone does not establish a purge problem in this database.
threadpool-waits | Label of threadpool-waits (whole server) | Info | Average worker wait time over the counters' history; this does not establish a worker shortage now. The worker finding checks the amount and the database's own evidence.
compiles-per-batch | Label of compiles-per-batch (whole server) | Info | New plan compilations compared with batches across the server. Compilation is normal; the ratio alone does not establish pressure in this database.
batch-requests | Batch requests (whole server) | Info | -
connections | Connections (whole instance) | Info | -
threadpool-waiting | Label of threadpool-waiting (whole server) | Info | Requests waiting at the scan's instant. Sample again to establish whether the queue persists before changing settings.
memory-grants-pending | Label of memory-grants-pending (whole server) | Good | No requests in this queue when the scan ran. Historical waits are reported separately.
oldest-transaction | Label of oldest-transaction | Info | A cleanup holder observed at the scan's instant; no long-held-cleanup finding is supported by this scan.

azure:
cpu-use | CPU used against its limit | Watch | 1h selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 100%. At or above 95% of this database's limit in 25% of samples. A warning needs at least 10% of samples near the limit.
data-io | Data I/O (accounting unknown) | Info | The native source reports I/O utilization against its limit, but does not establish which I/O it accounts for. 1h selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 0%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
log-write-use | Log throughput used against its limit | Good | 1h selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 0%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
workers-use | Worker slots used against their limit | Good | 1h selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 0.2%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
memory-use | Memory allocated against its limit | Info | 1h selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 20%. At or above 95% of this database's limit in 0% of samples. Allocated memory includes cache; a full cache is normal and is not graded as memory pressure.

azure, sparse:
cpu-use | CPU used against its limit | Info | 1h selected; 57 minutes of resource samples available. Average over 57 minutes of recorded samples; peak 50%. At or above 95% of this database's limit in 0% of samples. Too little coverage to judge sustained pressure; at least 30 minutes of samples are needed.
data-io | Data I/O (accounting unknown) | Info | The native source reports I/O utilization against its limit, but does not establish which I/O it accounts for. 1h selected; 57 minutes of resource samples available. Average over 57 minutes of recorded samples; peak 0%. At or above 95% of this database's limit in 0% of samples. Too little coverage to judge sustained pressure; at least 30 minutes of samples are needed.
log-write-use | Log throughput used against its limit | Info | 1h selected; 57 minutes of resource samples available. Average over 57 minutes of recorded samples; peak 0%. At or above 95% of this database's limit in 0% of samples. Too little coverage to judge sustained pressure; at least 30 minutes of samples are needed.
workers-use | Worker slots used against their limit | Info | 1h selected; 57 minutes of resource samples available. Average over 57 minutes of recorded samples; peak 0.2%. At or above 95% of this database's limit in 0% of samples. Too little coverage to judge sustained pressure; at least 30 minutes of samples are needed.
memory-use | Memory allocated against its limit | Info | 1h selected; 57 minutes of resource samples available. Average over 57 minutes of recorded samples; peak 20%. At or above 95% of this database's limit in 0% of samples. Allocated memory includes cache; a full cache is normal and is not graded as memory pressure.

azure, no window:
cpu-use | CPU used against its limit | Good | Average over 60 minutes of recorded samples; peak <0.01%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
data-io | Data I/O (accounting unknown) | Info | The native source reports I/O utilization against its limit, but does not establish which I/O it accounts for. Average over 60 minutes of recorded samples; peak 0%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
log-write-use | Log throughput used against its limit | Good | Average over 60 minutes of recorded samples; peak 0%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
workers-use | Worker slots used against their limit | Good | Average over 60 minutes of recorded samples; peak 0.2%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
memory-use | Memory allocated against its limit | Info | Average over 60 minutes of recorded samples; peak 20%. At or above 95% of this database's limit in 0% of samples. Allocated memory includes cache; a full cache is normal and is not graded as memory pressure.

azure, a week selected:
cpu-use | CPU used against its limit | Good | 7d selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 3%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
data-io | Data I/O (accounting unknown) | Info | The native source reports I/O utilization against its limit, but does not establish which I/O it accounts for. 7d selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 0%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
log-write-use | Log throughput used against its limit | Good | 7d selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 0%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
workers-use | Worker slots used against their limit | Good | 7d selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 0.2%. At or above 95% of this database's limit in 0% of samples. A warning needs at least 10% of samples near the limit.
memory-use | Memory allocated against its limit | Info | 7d selected; 60 minutes of resource samples available. Average over 60 minutes of recorded samples; peak 20%. At or above 95% of this database's limit in 0% of samples. Allocated memory includes cache; a full cache is normal and is not graded as memory pressure."#;

    #[test]
    fn full_memory_allocation_and_an_empty_current_queue_do_not_assert_pressure() {
        let mut s = azure(|_| 2.0);
        for sample in &mut s.resources {
            sample.memory_pct = Some(100.0);
        }
        let p = s.pressure.as_mut().unwrap();
        p.signals.push(Signal::new(
            "memory-grants-pending",
            "Requests waiting for memory",
            0.0,
            SignalUnit::Count,
            SignalScope::Now,
        ));
        grade_on_evidence(&mut s);
        grade_findings(&mut s, &[]);
        let p = s.pressure.unwrap();
        assert_eq!(p.signal(&culprit_model::MetricKey::from_static("memory-use")).unwrap().status, SignalStatus::Info);
        assert_eq!(
            p.signal(&culprit_model::MetricKey::from_static("memory-grants-pending")).unwrap().status,
            SignalStatus::Good
        );
    }
}

#[cfg(test)]
mod label_pins;
