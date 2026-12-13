//! Register the shared deadlock diagnosis with the production evidence assessment.
use crate::Finding;
#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_checks::deadlocks::DeadlocksDiagnosis;
use culprit_model::{
    CheckId,
    finding::{Category, CheckInfo},
    t,
};

const ID: &str = "deadlocks";

fn declared_id() -> CheckId {
    CheckId::parse(ID).expect("declared check ID")
}

pub(crate) fn bind() -> DeadlocksDiagnosis {
    DeadlocksDiagnosis::new(declared_id())
}

pub(crate) const CHECKS: &[super::BuiltinCheck] = &[&DeadlocksCheck];

pub fn deadlocks_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.deadlocks.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|support| support.deadlocks),
        requires: vec![],
        description: t!("check.deadlocks.info.description"),
    }
}

check!(DeadlocksCheck: deadlocks_info, kit = run, evidence = &[Evidence::Deadlocks]);

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind()])?.into_iter().map(Finding::from).collect())
}

/// The findings the check makes of `snapshot`.
#[cfg(test)]
fn deadlocks(snapshot: &Snapshot) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let source = crate::ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&contributions).unwrap();
    run(source, &scan).unwrap()
}

#[cfg(test)]
mod tests {
    use super::{Snapshot, deadlocks};

    use culprit_model::deadlock::{Deadlock, DeadlockProcess, DeadlockReport, DeadlockResource, LockHolder};
    use culprit_model::reports::dashboard::{TileKey, TileStatus};
    use culprit_model::{MeasurementScope, Severity};

    fn deadlock_for(engine_id: &culprit_model::EngineId, at: &str) -> Deadlock {
        let process = |id: &str, victim| DeadlockProcess {
            id: id.into(),
            session: Some(id.into()),
            victim,
            statement: Some(format!("UPDATE x {id}")),
            application: Some("orders-api".into()),
            database: Some("culprit_demo".into()),
            ..Default::default()
        };
        let resource = |object: &str, index: &str, holder: &str, waiter: &str| DeadlockResource {
            id: format!("{object}{index}"),
            kind: "keylock".into(),
            object: Some(object.into()),
            index: Some(index.into()),
            holders: vec![LockHolder { process: holder.into(), mode: Some("X".into()) }],
            waiters: vec![LockHolder { process: waiter.into(), mode: Some("S".into()) }],
        };
        let mut d = Deadlock::new(
            "system_health",
            Some(at.into()),
            vec![process("61", true), process("64", false)],
            vec![
                resource("shop.customers", "ix_customers_email", "64", "61"),
                resource("shop.customers", "PK_customers", "61", "64"),
            ],
        );
        {
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(engine_id)).unwrap();
            let owner = roster.require(engine_id).unwrap();
            culprit_model::deadlock::classify_in(owner.spec(), &mut d)
        };
        d
    }

    #[test]
    fn repeated_deadlocks_become_one_finding_per_pattern() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.deadlocks = Some(DeadlockReport {
            scope: Some(MeasurementScope::Database),
            deadlocks: (0..6)
                .map(|i| deadlock_for(&snapshot.server.engine, &format!("2026-10-11T1{i}:00:00Z")))
                .collect(),
            source: "system_health event files".into(),
            since_hours: 24.0,
            ..Default::default()
        });
        let found = deadlocks(&snapshot);
        assert_eq!(found.len(), 1);
        let f = &found[0];
        assert_eq!(f.id, "deadlocks:key-lookup:shop.customers");
        assert_eq!(f.title, "Two queries deadlocked 6 times in the last day (key-lookup deadlock on shop.customers)");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.last_seen.as_deref(), Some("2026-10-11T15:00:00Z"));
        let fix = f.fix.as_ref().unwrap();
        assert!(fix.summary.starts_with("Make the read skip the lookup"));
        assert!(fix.summary.contains("Or let reads stop taking shared locks"));
        assert!(
            crate::test_support::granted_fix(&snapshot, fix)
                .as_deref()
                .is_some_and(|s| s.contains("ALTER DATABASE [culprit_demo] SET READ_COMMITTED_SNAPSHOT ON"))
        );
    }

    /// The fix offered as another way is named by what it is, in the language's own words after "Or": German keeps
    /// the capital of the noun it starts with.
    #[test]
    fn the_alternative_fix_is_named_in_the_languages_words() {
        culprit_model::i18n::scope("de", || {
            let mut snapshot: Snapshot =
                serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
            snapshot.deadlocks = Some(DeadlockReport {
                scope: Some(MeasurementScope::Database),
                deadlocks: vec![deadlock_for(&snapshot.server.engine, "2026-10-11T10:00:00Z")],
                source: "system_health event files".into(),
                since_hours: 24.0,
                ..Default::default()
            });
            let found = deadlocks(&snapshot);
            let fix = found[0].fix.as_ref().unwrap();
            assert!(fix.summary.contains("Oder Lesevorgänge ohne gemeinsame Sperren ausführen:"), "{}", fix.summary);
        });
    }

    #[test]
    fn shared_or_unknown_deadlocks_keep_history_without_database_findings_or_counts() {
        for engine in [
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_portable_roster::engine_ids::MYSQL,
            culprit_portable_roster::engine_ids::POSTGRES,
        ] {
            for scope in [None, Some(MeasurementScope::Server), Some(MeasurementScope::Unknown)] {
                for database_label in [None, Some("culprit_demo"), Some("billing")] {
                    let mut snapshot = crate::analysis::waits::snapshot_with(engine.clone());
                    let mut graph = deadlock_for(&snapshot.server.engine, &snapshot.taken_at);
                    for process in &mut graph.processes {
                        process.database = database_label.map(str::to_owned);
                    }
                    snapshot.deadlocks = Some(DeadlockReport {
                        scope,
                        deadlocks: vec![graph],
                        source: "pg_stat_database".into(),
                        counted: Some(400.0),
                        counted_since: Some("2026-10-01T00:00:00Z".into()),
                        since_hours: 24.0,
                        ..Default::default()
                    });
                    assert!(deadlocks(&snapshot).is_empty());
                    let original = snapshot.deadlocks.as_ref().unwrap().deadlocks.clone();
                    let report = {
                        let roster =
                            culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
                        let owner = roster.require(&snapshot.server.engine).unwrap();
                        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
                    };
                    let retained = report.snapshot.deadlocks.as_ref().unwrap();
                    assert_eq!(retained.deadlocks, original, "scope refusal preserves the original incident");
                    assert_eq!(retained.scope, scope);
                    assert_eq!(retained.counted, Some(400.0));
                    let assessment =
                        report.assessments.iter().find(|assessment| assessment.check == "deadlocks").unwrap();
                    assert_eq!(assessment.status, culprit_model::check_evidence::CheckStatus::InsufficientEvidence);
                    let dashboard = {
                        let report: &crate::Report = &report;
                        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(
                            &report.snapshot.server.engine,
                        ))
                        .unwrap();
                        let owner = roster.require(&report.snapshot.server.engine).unwrap();
                        crate::analysis::dashboard_in(
                            report,
                            culprit_model::engine_access::EngineAccess::admitted(owner),
                            crate::CheckEngines::Admitted(&roster).plans(),
                        )
                        .unwrap()
                    };
                    let tile = dashboard.tile(TileKey::Deadlocks).unwrap();
                    assert_eq!(tile.status, TileStatus::Unavailable);
                    assert!(tile.metrics.is_empty());
                    assert!(tile.items.is_empty());
                    let digest = {
                        let report: &crate::Report = &report;
                        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(
                            &report.snapshot.server.engine,
                        ))
                        .unwrap();
                        let owner = roster.require(&report.snapshot.server.engine).unwrap();
                        crate::analysis::digest_in(
                            report,
                            None,
                            5,
                            5,
                            culprit_model::engine_access::EngineAccess::admitted(owner),
                            crate::CheckEngines::Admitted(&roster).plans(),
                        )
                        .unwrap()
                    }
                    .deadlocks
                    .unwrap();
                    assert_eq!((digest.count, digest.counted, digest.new_since), (None, None, None));
                    assert!(digest.latest_at.is_none());
                    assert!(digest.patterns.is_empty());
                    assert!(digest.note.is_some());
                }
            }
        }
    }

    #[test]
    fn database_source_scope_qualifies_missing_and_cross_database_graph_labels() {
        for database_label in [None, Some("billing")] {
            let mut snapshot: Snapshot =
                serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
            let mut graph = deadlock_for(&snapshot.server.engine, "2026-10-11T11:00:00Z");
            for process in &mut graph.processes {
                process.database = database_label.map(str::to_owned);
            }
            snapshot.deadlocks = Some(DeadlockReport {
                scope: Some(MeasurementScope::Database),
                deadlocks: vec![graph],
                source: "an arbitrary translated source label".into(),
                since_hours: 24.0,
                ..Default::default()
            });
            assert_eq!(deadlocks(&snapshot).len(), 1);
            let report = {
                let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            assert_eq!(
                {
                    let report: &crate::Report = &report;
                    let roster =
                        culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                            .unwrap();
                    let owner = roster.require(&report.snapshot.server.engine).unwrap();
                    crate::analysis::digest_in(
                        report,
                        None,
                        5,
                        5,
                        culprit_model::engine_access::EngineAccess::admitted(owner),
                        crate::CheckEngines::Admitted(&roster).plans(),
                    )
                    .unwrap()
                }
                .deadlocks
                .unwrap()
                .count,
                Some(1)
            );
            let dashboard = {
                let report: &crate::Report = &report;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::dashboard_in(
                    report,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            };
            let tile = dashboard.tile(TileKey::Deadlocks).unwrap();
            assert_ne!(tile.status, TileStatus::Unavailable);
            assert_eq!(tile.metrics[0].value, Some(1.0));
        }
    }

    #[test]
    fn empty_shared_or_unknown_history_is_never_a_healthy_database_zero() {
        for scope in [None, Some(MeasurementScope::Server), Some(MeasurementScope::Unknown)] {
            for counted in [None, Some(0.0)] {
                let mut snapshot: Snapshot =
                    serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
                snapshot.deadlocks = Some(DeadlockReport { scope, counted, ..Default::default() });
                let report = {
                    let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
                    let owner = roster.require(&snapshot.server.engine).unwrap();
                    crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
                };
                let dashboard = {
                    let report: &crate::Report = &report;
                    let roster =
                        culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                            .unwrap();
                    let owner = roster.require(&report.snapshot.server.engine).unwrap();
                    crate::analysis::dashboard_in(
                        report,
                        culprit_model::engine_access::EngineAccess::admitted(owner),
                        crate::CheckEngines::Admitted(&roster).plans(),
                    )
                    .unwrap()
                };
                let tile = dashboard.tile(TileKey::Deadlocks).unwrap();
                assert_eq!(tile.status, TileStatus::Unavailable);
                assert!(tile.metrics.is_empty());
                let digest = {
                    let report: &crate::Report = &report;
                    let roster =
                        culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                            .unwrap();
                    let owner = roster.require(&report.snapshot.server.engine).unwrap();
                    crate::analysis::digest_in(
                        report,
                        None,
                        5,
                        5,
                        culprit_model::engine_access::EngineAccess::admitted(owner),
                        crate::CheckEngines::Admitted(&roster).plans(),
                    )
                    .unwrap()
                }
                .deadlocks
                .unwrap();
                assert_eq!((digest.count, digest.counted), (None, None));
            }
        }
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.deadlocks =
            Some(DeadlockReport { scope: Some(MeasurementScope::Database), since_hours: 24.0, ..Default::default() });
        let report = {
            let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(report.findings.iter().all(|finding| finding.check != "deadlocks"));
        let dashboard = {
            let report: &crate::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::dashboard_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let tile = dashboard.tile(TileKey::Deadlocks).unwrap();
        assert_eq!(tile.status, TileStatus::Good);
        assert_eq!(tile.metrics[0].value, Some(0.0));
        assert_eq!(
            {
                let report: &crate::Report = &report;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::digest_in(
                    report,
                    None,
                    5,
                    5,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .deadlocks
            .unwrap()
            .count,
            Some(0)
        );
    }

    // C1: InnoDB keeps its latest deadlock however old; one whose time is unknown claims no window and is Low.
    #[test]
    fn an_undated_deadlock_claims_no_window() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let mut undated = deadlock_for(&snapshot.server.engine, "2026-10-11T11:00:00Z");
        undated.at = None;
        snapshot.deadlocks = Some(DeadlockReport {
            scope: Some(MeasurementScope::Database),
            deadlocks: vec![undated],
            source: "InnoDB status".into(),
            since_hours: 24.0,
            ..Default::default()
        });
        let f = &deadlocks(&snapshot)[0];
        assert!(!f.title.contains("the last day"), "{}", f.title);
        assert!(f.title.contains("at an unknown time"), "{}", f.title);
        assert_eq!(f.severity, Severity::Low);
        assert!(f.caveats.iter().any(|c| c.contains("may be from long ago")));
    }

    // A source that keeps only its latest deadlocks says so on each pattern by that fact, whatever language its note is
    // in; another note (a permission it lacks) is no such caveat.
    #[test]
    fn a_source_that_keeps_only_its_latest_deadlocks_is_a_caveat_in_any_language() {
        let note = "Lu depuis la mémoire tampon de system_health.";
        for (fixture, supported) in [
            (include_str!("../../../../../fixtures/mssql-demo.json"), true),
            (include_str!("../../../../../fixtures/mysql-demo.json"), true),
            (include_str!("../../../../../fixtures/postgres-demo.json"), true),
            (include_str!("../../../../../fixtures/yugabyte-demo.json"), false),
        ] {
            let mut snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let mut graph = deadlock_for(&snapshot.server.engine, &snapshot.taken_at);
            for process in &mut graph.processes {
                process.database = Some(snapshot.server.database.clone());
            }
            for recent_only in [true, false] {
                snapshot.deadlocks = Some(DeadlockReport {
                    scope: Some(MeasurementScope::Database),
                    deadlocks: vec![graph.clone()],
                    since_hours: 24.0,
                    note: Some(note.into()),
                    recent_only,
                    ..Default::default()
                });
                let findings = deadlocks(&snapshot);
                assert_eq!(findings.len(), usize::from(supported), "{:?}", snapshot.server.engine);
                if let Some(finding) = findings.first() {
                    assert_eq!(finding.caveats.iter().any(|c| c == note), recent_only);
                }
            }
        }
    }

    // C14: with no statistics reset on record, PostgreSQL's counter has no window: a total, Low.
    #[test]
    fn a_postgres_counter_without_a_reset_has_no_window() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        snapshot.deadlocks = Some(DeadlockReport {
            scope: Some(MeasurementScope::Database),
            counted: Some(400.0),
            since_hours: 24.0,
            ..Default::default()
        });
        let f = &deadlocks(&snapshot)[0];
        assert!(f.title.contains("since its statistics began"), "{}", f.title);
        assert_eq!(f.severity, Severity::Low);
    }

    #[test]
    fn postgres_counter_without_graphs() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        snapshot.deadlocks = Some(DeadlockReport {
            scope: Some(MeasurementScope::Database),
            counted: Some(3.0),
            counted_since: Some("2026-10-01T00:00:00Z".into()),
            since_hours: 24.0,
            ..Default::default()
        });
        let found = deadlocks(&snapshot);
        assert_eq!(found[0].title, "PostgreSQL resolved 3 deadlocks since Oct 1");
        snapshot.deadlocks =
            Some(DeadlockReport { scope: Some(MeasurementScope::Database), counted: Some(0.0), ..Default::default() });
        assert!(deadlocks(&snapshot).is_empty());
    }
}
