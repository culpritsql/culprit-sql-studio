//! Core adapter binding `SnapshotDraft` and engine wait notes/activity to `culprit_checks::views::waits`.

use crate::SnapshotDraft as Snapshot;
#[cfg(test)]
use culprit_checks::views::waits::mean_recorded_ms;
use culprit_checks::views::waits::{WaitReading, WaitsInput};
use culprit_model::wait_categories::category_info_in;
use culprit_model::waits::{ActivityReport, WaitsReport};
use culprit_model::waits::{WaitClass, WaitMechanism};
#[cfg(test)]
use culprit_model::{WaitScope, t};

/// The measured class comes from the observation. The native label requires clearance.
struct DisplayWait<'a> {
    observed: &'a crate::WaitStat,
    display: &'a crate::WaitStat,
}

impl WaitReading for DisplayWait<'_> {
    fn measured_wait_ms(&self) -> Option<f64> {
        self.observed.measured_wait_ms()
    }

    fn wait_class(&self) -> WaitClass {
        self.observed.wait_class()
    }

    fn wait_type(&self) -> Option<&str> {
        self.display.wait_type()
    }

    fn wait_mechanism(&self) -> Option<WaitMechanism> {
        self.observed.wait_mechanism()
    }
}

impl crate::ResolvedSnapshot<'_> {
    /// Interpret this snapshot's waits with the engine admitted for that same input.
    pub fn waits(&self) -> Option<WaitsReport> {
        explain_in(self.wire(), culprit_model::engine_access::EngineAccess::admitted(self.engine()))
    }

    /// Build display labels and a wait report from the same admitted observations.
    /// The display snapshot must never decide whether a statement belongs to the workload.
    pub fn shared_waits(&self) -> culprit_model::error::Result<(Snapshot, Option<WaitsReport>)> {
        let display = crate::redact::redact_snapshot_in(self)?;
        let waits = self
            .wire()
            .waits
            .iter()
            .zip(&display.waits)
            .map(|(observed, display)| DisplayWait { observed, display })
            .collect::<Vec<_>>();
        let report = explain_observations(self.wire(), &display, &waits, self.engine(), self.engine().spec());
        Ok((display, report))
    }
}

pub fn explain_in(snapshot: &Snapshot, engine: culprit_model::engine_access::EngineAccess) -> Option<WaitsReport> {
    explain_with(snapshot, engine.resolved(), engine.profile())
}

pub(crate) fn explain_with(
    snapshot: &Snapshot,
    engine: culprit_model::ResolvedEngine,
    profile: &culprit_model::Profile,
) -> Option<WaitsReport> {
    explain_observations(snapshot, snapshot, &snapshot.waits, engine, profile)
}

fn explain_observations(
    snapshot: &Snapshot,
    display: &Snapshot,
    waits: &[impl WaitReading],
    engine: culprit_model::ResolvedEngine,
    profile: &culprit_model::Profile,
) -> Option<WaitsReport> {
    let spec = crate::native_spec(engine);
    let pending_memory_grants = snapshot
        .pressure
        .as_ref()
        .and_then(|p| {
            p.signal(&culprit_model::MetricKey::from_static(culprit_model::resources::signal_id::MEMORY_GRANTS_PENDING))
        })
        .map(|s| s.value);
    culprit_checks::views::waits::explain(WaitsInput {
        engine,
        profile,
        server: &snapshot.server,
        waits,
        workload: snapshot.workload.as_ref(),
        display_workload: display.workload.as_ref(),
        uptime_hours: snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours),
        native_wait_mechanism: &|native_type| spec.wait_rules().mechanism(native_type),
        query_handle: &crate::analysis::support::query_handle,
        pending_memory_grants,
        activity: activity(display, profile),
        engine_notes: &|scope| {
            (spec.waits().report_notes)(culprit_check_kit::wait_policy::WaitReportInput {
                server: &display.server,
                settings: &display.settings,
                sources: &display.sources,
                waits: &snapshot.waits,
                scope,
            })
        },
    })
}

fn activity(snapshot: &Snapshot, profile: &culprit_model::Profile) -> Option<ActivityReport> {
    let history = snapshot.activity_history()?;
    Some(culprit_yugabyte_knowledge::activity_report::activity(
        history,
        snapshot.queries().iter().map(|query| (query.id.as_str(), query.text.as_str())),
        |class| category_info_in(class, profile).0,
    ))
}

#[cfg(test)]
pub(crate) use tests::snapshot_with;

#[cfg(test)]
mod tests {
    use super::{Snapshot, WaitClass, WaitScope, mean_recorded_ms, t};
    use culprit_model::EngineId;
    use culprit_model::reports::dashboard::{TileKey, TileStatus};

    /// Fixture snapshots for tests, one per engine.
    pub(crate) fn snapshot_with(engine: EngineId) -> Snapshot {
        let text = match engine.as_str() {
            "mssql" => include_str!("../../../../../fixtures/mssql-demo.json"),
            "postgres" => include_str!("../../../../../fixtures/postgres-demo.json"),
            "mysql" => include_str!("../../../../../fixtures/mysql-demo.json"),
            "sqlite" | "clickhouse" => panic!("no sampled waits fixture for {engine:?}"),
            "yugabyte" => include_str!("../../../../../fixtures/yugabyte-demo.json"),
            _ => unreachable!("fixture requires a built-in engine"),
        };
        let mut snapshot: Snapshot = serde_json::from_str(text).expect("fixture is a snapshot");
        if let Some(w) = snapshot.workload.as_mut() {
            for query in &mut w.queries {
                query.waits.clear();
                query.waits_coverage = None;
            }
        }
        snapshot
    }

    fn wait(category: &str, wait_type: &str, ms: f64) -> crate::WaitStat {
        crate::WaitStat {
            mechanism: None,
            category: category.into(),
            wait_type: Some(wait_type.into()),
            wait_ms: Some(ms),
            tasks: None,
        }
    }

    fn sampled_activity() -> Snapshot {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::YUGABYTE);
        snapshot.waits.clear();
        let query = snapshot.queries()[0].id.clone();
        crate::facts::yugabyte::set_activity_history(
            &mut snapshot,
            Some(culprit_model::waits::ActivityHistory {
                period: culprit_model::waits::ActivityPeriod {
                    source: culprit_model::LocalizedText::raw("Native recorded activity"),
                    requested_start: "2026-10-01T00:00:00Z".into(),
                    requested_end: "2026-10-08T00:00:00Z".into(),
                    first_sample: Some("2026-10-07T00:00:00Z".into()),
                    last_sample: Some("2026-10-08T00:00:00Z".into()),
                    scope: culprit_model::workload::CounterScope::Node,
                    nodes: vec!["recorded-node".into()],
                    observations: 999.0,
                    weighted_observations: 999.0,
                    partial: false,
                    notes: vec![culprit_model::LocalizedText::raw("Weights are independent of elapsed query time")],
                },
                events: [
                    ("cpu", "YSQL", "OnCpu_Active", 1.0),
                    ("rpc", "YSQL", "TableRead", 3.0),
                    ("storage", "TServer", "RocksDB_ReadBlockFromFile", 2.0),
                ]
                .into_iter()
                .map(|(category, component, event, weight)| culprit_model::waits::ActivityEvent {
                    category: category.into(),
                    component: component.into(),
                    wait_event: event.into(),
                    query_id: Some(query.clone()),
                    node: Some("recorded-node".into()),
                    observations: 1.0,
                    weighted_observations: weight,
                })
                .collect(),
            }),
        );
        snapshot
    }

    #[test]
    fn activity_weights_never_become_query_time_or_borrow_the_workload_period() {
        let mut snapshot = sampled_activity();
        let report = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        assert!(report.total_ms.is_none() && report.categories.is_empty());
        assert_eq!(report.scope, WaitScope::Sampled);
        let activity = report.activity.unwrap();
        assert_eq!(activity.period.observations, 3.0);
        assert_eq!(activity.period.weighted_observations, 6.0);
        assert_eq!(activity.categories[0].key, WaitClass::Rpc);
        assert_eq!(activity.categories[0].share, 0.5);
        assert_eq!(activity.categories[0].events[0].node.as_deref(), Some("recorded-node"));
        assert_eq!(activity.categories[0].queries[0].share_of_category, 1.0);
        let workload = snapshot.workload.as_mut().unwrap();
        workload.window_hours = Some(9_000.0);
        workload.total_time_ms *= 100_000.0;
        for q in &mut workload.queries {
            q.executions *= 100_000.0;
            q.mean_time_ms *= 100_000.0;
        }
        assert_eq!(
            activity,
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::views::waits::explain_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .unwrap()
            .activity
            .unwrap()
        );
        let encoded = serde_json::to_value(&activity).unwrap();
        let query = &encoded["categories"][0]["queries"][0];
        assert!(query.get("share_of_query").is_none() && query.get("executions").is_none());
    }

    #[test]
    fn malformed_activity_is_partial_and_sample_shares_never_grade_resource_pressure() {
        let mut snapshot = sampled_activity();
        let history = crate::facts::yugabyte::activity_history_mut(&mut snapshot).unwrap();
        let mut invalid = history.events[0].clone();
        invalid.weighted_observations = f64::INFINITY;
        history.events.push(invalid);
        history.events[0].category = "lock".into();
        history.events[0].weighted_observations = 1e12;
        let activity = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap()
        .activity
        .unwrap();
        assert!(activity.period.partial && activity.period.weighted_observations.is_finite());
        let report = {
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let dashboard = {
            let report: &crate::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::dashboard_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        };
        let tile = dashboard.tiles.iter().find(|t| t.key == TileKey::Waits).unwrap();
        assert_eq!(tile.status, TileStatus::Info);
        assert!(tile.takeaway.contains("sample weight"));
    }

    #[test]
    fn zero_statement_waits_do_not_relabel_server_totals_as_a_query_store_window() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.waits = vec![wait("Memory", "RESOURCE_SEMAPHORE", 600_000.0)];
        snapshot.workload.as_mut().unwrap().queries[0].waits = vec![wait("Lock", "Lock", 0.0)];
        let report = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::SinceStartup);
        assert!(report.source.starts_with("Server totals"));
    }

    #[test]
    fn accumulated_waits_above_elapsed_keep_exact_totals_and_a_named_average_on_every_engine() {
        for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
            let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
            snapshot.server.engine = engine.clone();
            snapshot.waits = vec![wait("Lock", "native-lock", 6_000.0)];
            let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
            query.executions = 2.0;
            query.total_time_ms = 1_000.0;
            query.waits = snapshot.waits.clone();
            query.waits_coverage = Some(culprit_model::waits::QueryWaitCoverage {
                classes: vec![culprit_model::waits::WaitClass::Lock],
                complete: true,
            });
            let report = {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::views::waits::explain_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .unwrap();
            assert_eq!(report.total_ms, Some(6_000.0), "{engine:?}");
            let category = &report.categories[0];
            assert_eq!((category.wait_ms, category.share), (6_000.0, 1.0));
            let row = &category.queries[0];
            assert_eq!((row.wait_ms, row.mean_recorded_ms), (6_000.0, Some(3_000.0)));
            let fields = serde_json::to_value(row).unwrap();
            assert!(fields.get("share_of_query").is_none() && fields.get("share_of_category").is_none());
            assert!(report.notes.iter().any(|note| note.contains("parallel workers")));
        }
    }

    #[test]
    fn observed_partial_attribution_keeps_positives_without_asserting_absent_classes_are_zero() {
        for coverage in [
            None,
            Some(culprit_model::waits::QueryWaitCoverage {
                classes: vec![culprit_model::waits::WaitClass::Lock],
                complete: false,
            }),
        ] {
            let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
            snapshot.waits = vec![wait("Lock", "native-lock", 6_000.0)];
            let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
            query.waits = snapshot.waits.clone();
            query.waits_coverage = coverage;
            let report = {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::views::waits::explain_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .unwrap();
            assert_eq!(report.categories.len(), 1);
            assert_eq!(report.categories[0].queries.len(), 1);
            assert_eq!(report.categories[0].queries[0].wait_ms, 6_000.0);
            assert!(report.notes.iter().any(|note| note.contains("not measured zeroes")), "{:?}", report.notes);
        }
    }

    #[test]
    fn unknown_execution_denominators_never_turn_a_total_into_a_per_execution_average() {
        for executions in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::MIN_POSITIVE] {
            assert_eq!(mean_recorded_ms(6_000.0, executions), None);
        }
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.waits = vec![wait("Lock", "native-lock", 6_000.0)];
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.executions = 0.0;
        query.waits = snapshot.waits.clone();
        let report = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        let row = &report.categories[0].queries[0];
        assert_eq!(row.wait_ms, 6_000.0);
        assert_eq!(row.mean_recorded_ms, None);
    }

    #[test]
    fn postgres_native_io_never_becomes_cpu_or_an_elapsed_residual() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        snapshot.waits = vec![wait("IO", "data files", 6_000.0)];
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.executions = 2.0;
        query.total_time_ms = 1_000.0;
        query.cpu_time_ms = None;
        query.waits = snapshot.waits.clone();
        let report = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        assert_eq!(report.total_ms, Some(6_000.0));
        assert_eq!(report.categories.len(), 1);
        assert!(
            !report
                .categories
                .iter()
                .any(|category| category.key == WaitClass::Cpu || category.key == WaitClass::Other)
        );
        let io = report.categories.iter().find(|category| category.key == WaitClass::Io).unwrap();
        assert_eq!(io.queries[0].mean_recorded_ms, Some(3_000.0));
        assert_eq!(snapshot.queries()[0].cpu_time_ms, None);
    }

    #[test]
    fn native_category_and_query_totals_keep_independent_populations_without_an_inferred_contribution() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.waits = vec![wait("Parallelism", "native-workers", 17_700.0)];
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.executions = 2.0;
        query.waits = vec![wait("Parallelism", "native-workers", 120_000.0)];
        let report = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        assert_eq!(report.total_ms, Some(17_700.0));
        let category = &report.categories[0];
        assert_eq!(category.wait_ms, 17_700.0);
        assert_eq!(category.queries[0].wait_ms, 120_000.0);
        assert_eq!(category.queries[0].mean_recorded_ms, Some(60_000.0));
        let detail = category.detail.as_deref().unwrap();
        assert!(detail.contains("recorded 2 min"), "{detail}");
        assert!(!detail.contains('%') && !detail.contains("accounts for"), "{detail}");
        assert!(report.notes.iter().any(|note| note.contains("different populations")));
    }

    fn reader_waits(text: &str) -> Snapshot {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.waits = vec![wait("Lock", "Lock", 300.0)];
        let mut query = snapshot.queries()[0].clone();
        query.plan = None;
        query.text = text.into();
        query.object_name = None;
        query.resolved_write_target = None;
        query.waits = snapshot.waits.clone();
        snapshot.workload.as_mut().unwrap().queries = vec![query];
        snapshot
    }

    #[test]
    fn wait_attribution_keeps_the_observed_statement_when_display_ids_repeat() {
        let mut snapshot = reader_waits("SELECT id FROM dbo.Orders");
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        let mut excluded = queries[0].clone();
        excluded.text = "EXPLAIN SELECT id FROM dbo.Other".into();
        excluded.query_hash = Some("other".into());
        queries.insert(0, excluded);

        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let report = source.waits().unwrap();
        let category = &report.categories[0];
        assert_eq!(category.queries.len(), 1);
        assert_eq!(category.queries[0].text, "SELECT id FROM dbo.Orders");
        assert!(category.detail.as_deref().unwrap().contains("Orders"));
        let (display, shared) = source.shared_waits().unwrap();
        let shared = shared.unwrap();
        assert_eq!(shared.categories[0].queries[0].text, display.queries()[1].text);
        assert!(!shared.categories[0].queries[0].text.contains("EXPLAIN"));
    }

    #[test]
    fn wait_labels_require_the_admitted_maintenance_policy() {
        let snapshot = reader_waits("UPDATE STATISTICS dbo.[Orders]");
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let reports_refresh = |source: crate::ResolvedSnapshot<'_>| {
            let report = source.waits().unwrap();
            report.categories[0].detail.as_deref().unwrap().contains("statistics refresh")
        };
        let portable = culprit_check_kit::engine_policy::AnalysisPolicies::default();
        assert!(reports_refresh(source));
        assert!(!reports_refresh(source.with_policies(&portable)));
    }

    #[test]
    fn categories_carry_queries_and_plain_detail() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.waits =
            vec![wait("Network", "Network IO", 600.0), wait("Lock", "Lock", 300.0), wait("CPU", "CPU", 100.0)];
        let w = snapshot.workload.as_mut().unwrap();
        w.queries[0].rows = Some(w.queries[0].executions * 80_000.0);
        w.queries[0].waits = vec![wait("Network", "Network IO", 500.0)];
        w.queries[1].waits = vec![wait("Lock", "Lock", 300.0), wait("Network", "Network IO", 100.0)];
        let report = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::Window);
        assert_eq!(report.categories[0].key, WaitClass::Network);
        assert_eq!(report.categories[0].label, "Sending results");
        assert_eq!(report.categories[0].queries.len(), 2);
        assert_eq!(report.categories[0].queries[0].wait_ms, 500.0);
        assert!(
            report.categories[0].detail.as_deref().unwrap().contains("80K+ rows per call"),
            "{:?}",
            report.categories[0].detail
        );
        assert!(
            report.categories[1]
                .detail
                .as_deref()
                .unwrap()
                .contains("capture the blocked request, native resource and holder")
        );
        assert!(report.categories[2].attribution.is_some(), "CPU has no attributed queries");
    }

    #[test]
    fn mysql_and_postgres_say_what_they_cannot_measure() {
        let mut mysql = snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
        mysql.waits = vec![
            wait("Table IO", "wait/io/table/sql/handler", 900.0),
            wait("Lock", "wait/lock/table/sql/handler", 100.0),
        ];
        mysql.workload.as_mut().unwrap().queries[0].waits = vec![wait("Lock", "Lock", 80.0)];
        let report = {
            let snapshot: &crate::SnapshotDraft = &mysql;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::SinceStartup);
        let rows = report.categories.iter().find(|c| c.key == WaitClass::Rows).unwrap();
        assert!(rows.queries.is_empty() && rows.attribution.as_deref().unwrap().contains("server-wide"));
        let lock = report.categories.iter().find(|c| c.key == WaitClass::Lock).unwrap();
        assert_eq!(lock.queries.len(), 1);

        let mut pg = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        pg.waits = vec![wait("Other", "statement time", 1000.0)];
        pg.settings.retain(|s| s.name != "track_io_timing");
        let report = {
            let snapshot: &crate::SnapshotDraft = &pg;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::Statements);
        assert!(report.notes.iter().any(|n| n.contains("track_io_timing")));
    }

    #[test]
    fn only_a_known_disabled_io_setting_permits_a_change_when_the_setting_is_present() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        snapshot.waits = vec![wait("Other", "statement time", 1000.0)];
        for (value, advise) in [("yes", false), ("future_mode", false), ("", false), ("no", true)] {
            let setting = snapshot.settings.iter_mut().find(|setting| setting.name == "track_io_timing").unwrap();
            setting.value = value.to_owned();
            let report =
                super::explain_in(&snapshot, culprit_model::engine_access::EngineAccess::admitted(owner)).unwrap();
            assert_eq!(report.notes.iter().any(|note| note.contains("track_io_timing")), advise, "{value:?}");
        }
    }

    // C19: the note follows the setting. A cached database with timing on reads nothing from disk, which is no reason
    // to ask for timing; with it off, the advice is worded where the server runs.
    #[test]
    fn the_io_timing_note_follows_the_setting() {
        let mut pg = snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        pg.waits = vec![wait("Other", "statement time", 1000.0)];
        assert!(
            !{
                let snapshot: &crate::SnapshotDraft = &pg;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::views::waits::explain_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .unwrap()
            .notes
            .iter()
            .any(|n| n.contains("track_io_timing")),
            "it is on in the demo"
        );
        for s in pg.settings.iter_mut().filter(|s| s.name == "track_io_timing") {
            s.value = "off".into();
        }
        {
            let server = &mut pg.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
        };
        let notes = {
            let snapshot: &crate::SnapshotDraft = &pg;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap()
        .notes;
        let note = notes.iter().find(|n| n.contains("track_io_timing")).unwrap();
        assert!(note.contains("DB parameter group") && !note.contains("ALTER SYSTEM"), "{note}");
    }

    // C19: wait capture is suggested only where it exists: Query Store on, SQL Server 2017 or later.
    #[test]
    fn wait_capture_is_suggested_only_where_it_exists() {
        let mut s = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        s.waits = vec![wait("CPU", "SOS_SCHEDULER_YIELD", 100.0)];
        let set = |s: &mut Snapshot, name: &str, value: &str| {
            for x in s.settings.iter_mut().filter(|x| x.name == name) {
                x.value = value.into();
            }
        };
        set(&mut s, "query_store_options.wait_stats_capture_mode_desc", "OFF");
        let note = |s: &Snapshot| {
            {
                let snapshot: &crate::SnapshotDraft = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::views::waits::explain_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .unwrap()
            .notes
            .join(" ")
        };
        assert!(note(&s).contains("WAIT_STATS_CAPTURE_MODE = ON"));
        set(&mut s, "query_store_options.actual_state_desc", "READ_CAPTURE_SECONDARY");
        set(&mut s, "query_store_options.wait_stats_capture_mode_desc", "ON");
        assert!(
            !note(&s).contains("ALTER DATABASE"),
            "a valid secondary mode must not be treated as Query Store being off"
        );
        set(&mut s, "query_store_options.wait_stats_capture_mode_desc", "OFF");
        assert!(!note(&s).contains("ALTER DATABASE"));
        assert!(note(&s).contains(&t!("common.query_store.primary_configuration")));
        set(&mut s, "query_store_options.actual_state_desc", "OFF");
        assert!(note(&s).contains("Query Store is off"), "{}", note(&s));
        s.server.version = "13.0.6300.2".into();
        s.server.product = "SQL Server 2016".into();
        let text = note(&s);
        assert!(
            text.contains("SQL Server 2016 doesn't record waits per query")
                && !text.contains("WAIT_STATS_CAPTURE_MODE"),
            "{text}"
        );
    }

    // C19: SQL Server's Memory category holds allocations as well as grants; worker admission is separate from CPU.
    #[test]
    fn category_labels_say_what_they_hold() {
        let (label, meaning) = {
            let engine_id = culprit_portable_roster::engine_ids::MSSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            culprit_model::wait_categories::category_info_in(WaitClass::Memory, owner.spec())
        };
        assert_eq!(label, "Memory");
        assert!(meaning.contains("RESOURCE_SEMAPHORE") && meaning.contains("CMEMTHREAD"));
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let profile = owner.spec();
            assert!(
                !culprit_model::wait_categories::category_info_in(WaitClass::Cpu, profile).1.contains("THREADPOOL")
            );
            let (label, meaning) = culprit_model::wait_categories::category_info_in(WaitClass::Workers, profile);
            assert_eq!(label, "Execution workers");
            if owner.id() == culprit_portable_roster::engine_ids::CLICKHOUSE {
                assert_eq!(meaning, t!("core.engines.clickhouse.waits"));
            } else {
                assert!(meaning.contains("execution worker") && meaning.contains("CPU"));
            }
        }
    }

    #[test]
    fn nothing_to_explain_is_none() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.waits.clear();
        assert!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::views::waits::explain_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .is_none()
        );
    }
}

#[cfg(test)]
mod log_governance_tests {
    use super::{WaitClass, WaitScope, snapshot_with};

    #[test]
    fn historical_reasons_remain_independent_from_current_components_and_generic_log_storage() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.pressure = None;
        let names = [
            "RBIO_RG_STORAGE",
            "RBIO_RG_REPLICA",
            "RBIO_RG_LOCALDESTAGE",
            "RBIO_RG_DESTAGE",
            "RBIO_RG_GEOREPLICA",
            "RBIO_RG_STORAGE_CHECKPOINT",
            "RBIO_RG_MIGRATION_TARGET",
        ];
        snapshot.waits = names
            .into_iter()
            .map(|name| crate::WaitStat {
                category: culprit_model::waits::WaitClass::LogGovernance.category().into(),
                wait_type: Some(name.into()),
                wait_ms: Some(100.0),
                tasks: Some(1.0),
                mechanism: crate::native_spec(
                    culprit_portable_roster::builtin_roster()
                        .require(&culprit_portable_roster::engine_ids::MSSQL)
                        .unwrap(),
                )
                .wait_rules()
                .mechanism(name),
            })
            .collect();
        snapshot.waits.push(crate::WaitStat {
            category: culprit_model::waits::WaitClass::Log.category().into(),
            wait_type: Some("WRITELOG".into()),
            wait_ms: Some(10.0),
            tasks: Some(1.0),
            mechanism: None,
        });
        let report = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::views::waits::explain_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::SinceStartup);
        let governance = report.categories.iter().find(|row| row.key == WaitClass::LogGovernance).unwrap();
        assert_eq!(governance.mechanisms.len(), 7);
        assert_eq!(governance.wait_ms, 700.0);
        assert!(governance.queries.is_empty());
        assert!(governance.meaning.contains("Historical totals"));
        assert!(!governance.meaning.contains("disk"));
        for row in &governance.mechanisms {
            assert_eq!(row.wait_ms, 100.0);
            assert_eq!(row.native_types.len(), 1);
            assert!(governance.detail.as_ref().unwrap().contains(&row.native_types[0]));
        }
        let log = report.categories.iter().find(|row| row.key == WaitClass::Log).unwrap();
        assert!(log.mechanisms.is_empty());
        assert_eq!(log.wait_ms, 10.0);
    }

    #[test]
    fn a_forged_mechanism_or_another_engines_same_named_wait_cannot_supply_typed_subtotals() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines().filter(|owner| owner.spec().wait_sampling().is_some()) {
            let mut snapshot = snapshot_with(owner.id());
            snapshot.waits = vec![crate::WaitStat {
                category: culprit_model::waits::WaitClass::LogGovernance.category().into(),
                wait_type: Some("WRITELOG".into()),
                wait_ms: Some(100.0),
                tasks: None,
                mechanism: crate::native_spec(
                    culprit_portable_roster::builtin_roster()
                        .require(&culprit_portable_roster::engine_ids::MSSQL)
                        .unwrap(),
                )
                .wait_rules()
                .mechanism("RBIO_RG_STORAGE"),
            }];
            let report = crate::analysis::views::waits::explain_in(
                &snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
            .unwrap();
            assert!(report.categories.iter().all(|row| row.mechanisms.is_empty()));
        }
    }
}

#[cfg(test)]
mod period_pins;
#[cfg(test)]
mod query_store_note_pins;
