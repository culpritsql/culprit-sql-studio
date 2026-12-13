use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_core::analysis::evidence::Requirement;
use culprit_core::{Check, Finding, SnapshotDraft as Snapshot};
use culprit_model::{
    CollectorNote,
    check_evidence::{CheckEvidence, CheckStatus},
    coverage::{SourceOutcome, SourceState},
    finding::{Category, CheckInfo},
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap()
}

/// The same database scanned an hour later. Running totals can show what changed between two scans, never between a
/// scan and itself.
fn later(mut s: Snapshot) -> Snapshot {
    s.id = "20261011T125421.000Z".into();
    s.taken_at = "2026-10-11T12:54:21Z".into();
    s
}

#[test]
fn typed_success_is_not_reinterpreted_as_failure_by_informational_notes() {
    let mut s = snapshot();
    crate::check_analysis::record(&mut s, "indexes", SourceState::Collected, None);
    s.notes.push(CollectorNote {
        collector: "indexes".into(),
        message: culprit_model::LocalizedText::raw("Counters cover only this database."),
        table: None,
    });
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::IndexCatalog],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
}

#[test]
fn empty_partial_and_unavailable_are_distinct_and_do_not_invent_negative_results() {
    let mut s = snapshot();
    for (state, expected) in [
        (SourceState::Collected, "available"),
        (SourceState::Empty, "available"),
        (SourceState::Partial, "insufficient"),
        (SourceState::Unavailable, "unavailable"),
        (SourceState::NotApplicable, "inapplicable"),
    ] {
        s.sources = vec![SourceOutcome {
            source: culprit_model::SourceId::parse("team.policy").expect("a valid source identifier"),
            state,
            reason: Some(culprit_model::LocalizedText::raw("Source explanation")),
        }];
        let result = {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Source("team.policy")],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        };
        let actual = match result {
            CheckEvidence::Available => "available",
            CheckEvidence::Insufficient(_) | CheckEvidence::Queries { .. } => "insufficient",
            CheckEvidence::Unavailable(_) => "unavailable",
            CheckEvidence::NotApplicable(_) => "inapplicable",
        };
        assert_eq!(actual, expected);
    }
    s.sources.clear();
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Source("team.policy")],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    let configured_source = String::from("configured.policy");
    s.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(&configured_source).unwrap(),
        state: SourceState::Collected,
        reason: None,
    });
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Source(&configured_source)],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
}

struct Policy {
    id: &'static str,
    calls: Arc<AtomicUsize>,
}
impl Check for Policy {
    fn info_in(&self, _engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: culprit_model::CheckId::parse(self.id).unwrap(),
            title: "Team policy".into(),
            category: Category::Maintenance,
            engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
            requires: Vec::new(),
            description: String::new(),
        }
    }
    fn evidence_in(&self, s: &Snapshot, _engine: culprit_model::engine_access::EngineAccess) -> CheckEvidence {
        {
            let snapshot: &culprit_core::SnapshotDraft = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Source("team.policy")],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
    }
    fn run_in(
        &self,
        _: &Snapshot,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Vec::new()
    }
}

#[test]
fn external_checks_declare_requirements_without_a_central_id_registry() {
    for id in ["team.original", "team.renamed"] {
        for (state, expected, runs) in [
            (SourceState::Empty, CheckStatus::Assessed, 1),
            (SourceState::Partial, CheckStatus::InsufficientEvidence, 1),
            (SourceState::Unavailable, CheckStatus::Unavailable, 0),
            (SourceState::NotApplicable, CheckStatus::NotApplicable, 0),
        ] {
            let mut s = snapshot();
            s.sources.push(SourceOutcome {
                source: culprit_model::SourceId::parse("team.policy").expect("a valid source identifier"),
                state,
                reason: Some(culprit_model::LocalizedText::raw("Source explanation")),
            });
            let calls = Arc::new(AtomicUsize::new(0));
            let report = {
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(
                    snapshot,
                    &[Arc::new(Policy { id, calls: calls.clone() })],
                    &roster,
                    owner,
                )
                .unwrap()
            };
            assert_eq!(report.assessments.iter().find(|a| a.check == id).unwrap().status, expected);
            assert_eq!(calls.load(Ordering::SeqCst), runs);
        }
    }
}

#[test]
fn requirements_compose_and_missing_measurements_remain_unknown() {
    let mut s = snapshot();
    crate::check_analysis::record(&mut s, "indexes", SourceState::Partial, Some("One catalog part timed out"));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::IndexCatalog, Requirement::Query(QueryMeasure::Work)],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Unavailable(_)
    ));
    assert!(
        matches!(
            {
                let snapshot: &culprit_core::SnapshotDraft = &s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::evidence::assess_in(
                    &[Requirement::Incomplete("Not enough history"), Requirement::IndexCatalog],
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            },
            CheckEvidence::Unavailable(_)
        ),
        "a missing mandatory source wins regardless of declaration order"
    );
    s.sources = snapshot().sources;
    s.workload.as_mut().unwrap().queries.iter_mut().for_each(|q| q.costs = None);
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Query(QueryMeasure::Planning)],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    s.workload = None;
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Query(QueryMeasure::Work)],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Unavailable(_)
    ));
}

#[test]
fn partial_workload_keeps_positive_evidence_without_claiming_complete_assessment() {
    let mut s = snapshot();
    crate::check_analysis::record(&mut s, "workload", SourceState::Partial, Some("Other roles are not visible"));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Query(QueryMeasure::Work)],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    assert!(
        {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .iter()
        .any(|f| f.check == "heavy-query")
    );
}

#[test]
fn successful_fallback_is_not_blocked_by_an_unused_source_failure() {
    let mut s = snapshot();
    s.workload.as_mut().unwrap().kind = Some(culprit_model::WorkloadKind::PlanCache);
    s.sources = vec![
        SourceOutcome {
            source: culprit_model::SourceId::parse("query_store").expect("a valid source identifier"),
            state: SourceState::Unavailable,
            reason: Some(culprit_model::LocalizedText::raw("Query Store unavailable")),
        },
        SourceOutcome {
            source: culprit_model::SourceId::parse("plan_cache").expect("a valid source identifier"),
            state: SourceState::Collected,
            reason: None,
        },
    ];
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Query(QueryMeasure::Work)],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
}

#[test]
fn an_unrecorded_empty_catalog_is_not_proof_that_foreign_keys_do_not_exist() {
    let mut s = snapshot();
    s.foreign_keys.clear();
    s.sources.retain(|o| o.source != "foreign_keys");
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::IndexCatalog, Requirement::ForeignKeys],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    crate::check_analysis::record(&mut s, "foreign_keys", SourceState::Empty, None);
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::IndexCatalog, Requirement::ForeignKeys],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::NotApplicable(_)
    ));
    crate::check_analysis::record(&mut s, "foreign_keys", SourceState::Unavailable, Some("Catalog read failed"));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::ForeignKeys, Requirement::IndexCatalog],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Unavailable(_)
    ));
}

#[test]
fn ungraded_or_invalid_pressure_is_not_a_healthy_negative_assessment() {
    let mut s = snapshot();
    let mut pressure = culprit_core::Pressure::default();
    pressure.signals.push(culprit_model::resources::Signal::new(
        "measured",
        "Measured",
        0.0,
        culprit_model::resources::SignalUnit::Count,
        culprit_model::waits::SignalScope::Now,
    ));
    s.pressure = Some(pressure);
    let needs = [Requirement::Pressure { signal: Some("measured"), timed_files: false, complete: true }];
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &needs,
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    s.pressure.as_mut().unwrap().signals[0].status = culprit_model::resources::SignalStatus::Good;
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &needs,
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
    s.pressure.as_mut().unwrap().signals[0].value = f64::NAN;
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &needs,
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
}

#[test]
fn every_failed_schema_source_blocks_advice_that_needs_a_complete_catalog() {
    for source in ["tables", "indexes", "columns", "foreign_keys", "catalog"] {
        let mut s = snapshot();
        crate::check_analysis::record(&mut s, source, SourceState::Unavailable, Some("Catalog read failed"));
        assert!(matches!(
            {
                let snapshot: &culprit_core::SnapshotDraft = &s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::evidence::assess_in(
                    &[Requirement::IndexCatalog],
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            },
            CheckEvidence::Unavailable(_)
        ));
        let report = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(
            {
                let report: &culprit_core::Report = &report;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                culprit_core::analysis::index_advice_in(
                    report,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_core::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .candidates
            .iter()
            .all(|c| c.sql.is_none()),
            "{source} is unavailable"
        );
    }
}

#[test]
fn unknown_docdb_sharding_cannot_prove_that_a_foreign_key_lacks_an_index() {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.json")).unwrap();
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::IndexCatalog],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
    s.indexes[0].docdb = None;
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::IndexCatalog],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Unavailable(_)
    ));
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f.check.as_str(), "unindexed-fk" | "filtered-scan" | "duplicate-index"))
    );
    assert!(
        {
            let report: &culprit_core::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::index_advice_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .candidates
        .iter()
        .all(|candidate| candidate.sql.is_none())
    );
}

#[test]
fn an_unavailable_catalog_cannot_turn_a_disappearing_finding_into_a_verified_fix() {
    let before = {
        let snapshot = snapshot();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let finding = before.findings.iter().find(|f| f.check == "duplicate-index").unwrap();
    let previous = {
        let report: &culprit_core::Report = &before;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::digest_in(
            report,
            None,
            100,
            0,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let mut s = snapshot();
    // Columns carry no capability lock, but the index checks require this source to be complete.
    crate::check_analysis::record(&mut s, "columns", SourceState::Unavailable, Some("Catalog request timed out."));
    let after = {
        let snapshot = later(s);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(!after.locked.iter().any(|l| l.check.id == finding.check));
    assert!(!after.findings.iter().any(|f| f.id == finding.id.as_str()));
    let verification = culprit_core::verification::compare_reports(&before, &after, &[finding.id.to_string()]);
    assert_eq!(verification.findings[0].status, culprit_core::VerifyStatus::Unknown);
    assert!(verification.findings[0].note.as_deref().unwrap().contains("timed out"));
    for changes in [
        {
            let report: &culprit_core::Report = &after;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_in(
                report,
                Some(&before),
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .unwrap(),
        {
            let report: &culprit_core::Report = &after;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_since_in(
                report,
                &previous,
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .unwrap(),
    ] {
        assert!(!changes.fixed.iter().any(|f| f.id == finding.id.as_str()));
    }
}

#[test]
fn a_finding_reclassified_under_another_cause_is_not_a_verified_improvement() {
    use culprit_core::{VerifyStatus, verification::compare_reports};
    use culprit_model::refinement::{RefinementDecision, RefinementOutcome};
    let before = {
        let snapshot = snapshot();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let finding = before.findings.iter().find(|f| f.check == "duplicate-index").unwrap();
    let retained = before.findings.iter().find(|f| f.id != finding.id && f.is_actionable()).unwrap();
    let previous = {
        let report: &culprit_core::Report = &before;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::digest_in(
            report,
            None,
            100,
            0,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    for outcome in [
        RefinementOutcome::Absorbed { into: retained.id.to_string() },
        RefinementOutcome::Covered { by: vec![retained.id.to_string()] },
    ] {
        let mut after = {
            let snapshot = later(snapshot());
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        after.findings.retain(|f| f.id != finding.id);
        let assessment = after.assessments.iter_mut().find(|a| a.check == finding.check.as_str()).unwrap();
        assessment.status = CheckStatus::Findings;
        assessment.reason = None;
        let ids = &[finding.id.to_string()];
        assert_eq!(compare_reports(&before, &after, ids).findings[0].status, VerifyStatus::Fixed);
        after.refinement.push(RefinementDecision {
            rule: "a more specific cause explains this observation".into(),
            finding: Some(finding.id.to_string()),
            outcome,
            queries: Vec::new(),
            tables: Vec::new(),
        });
        let verification = compare_reports(&before, &after, ids);
        assert_eq!(verification.findings[0].status, VerifyStatus::Unknown);
        assert!(verification.findings[0].note.as_deref().unwrap().contains("combined"));
        for changes in [
            {
                let report: &culprit_core::Report = &after;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                culprit_core::analysis::digest_in(
                    report,
                    Some(&before),
                    100,
                    0,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_core::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap(),
            {
                let report: &culprit_core::Report = &after;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                culprit_core::analysis::digest_since_in(
                    report,
                    &previous,
                    100,
                    0,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_core::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap(),
        ] {
            assert!(!changes.fixed.iter().any(|f| f.id == finding.id.as_str()));
        }
    }
}

#[test]
fn removing_a_duplicate_is_verified_by_the_real_catalog_assessment() {
    let before = {
        let snapshot = snapshot();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let finding = before.findings.iter().find(|f| f.check == "duplicate-index").unwrap();
    let previous = {
        let report: &culprit_core::Report = &before;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::digest_in(
            report,
            None,
            100,
            0,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let mut s = snapshot();
    s.indexes.retain(|i| format!("{}.{}.{}", i.schema, i.table, i.name) != finding.subject.name);
    let after = {
        let snapshot = later(s);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(after.assessments.iter().find(|a| a.check == finding.check.as_str()).unwrap().reason.is_none());
    assert_eq!(
        culprit_core::verification::compare_reports(&before, &after, &[finding.id.to_string()]).findings[0].status,
        culprit_core::VerifyStatus::Fixed
    );
    assert!(
        {
            let report: &culprit_core::Report = &after;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_since_in(
                report,
                &previous,
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .unwrap()
        .fixed
        .iter()
        .any(|f| f.id == finding.id.as_str())
    );
}

#[test]
fn a_measured_query_can_be_verified_without_borrowing_evidence_from_other_queries() {
    let mut s = snapshot();
    let w = s.workload.as_mut().unwrap();
    w.queries.truncate(1);
    let q = &mut w.queries[0];
    q.executions = 1000.0;
    q.mean_time_ms = 100.0;
    q.total_time_ms = 100_000.0;
    q.max_time_ms = Some(10_000.0);
    q.stddev_time_ms = Some(1000.0);
    q.plans.clear();
    let mut unrelated = q.clone();
    unrelated.id = "unrelated-one-off".into();
    unrelated.executions = 1.0;
    unrelated.stddev_time_ms = None;
    w.queries.push(unrelated);
    let before = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let finding = before.findings.iter().find(|f| f.check == "unstable-query").expect("a real unstable statement");
    let previous = {
        let report: &culprit_core::Report = &before;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::digest_in(
            report,
            None,
            100,
            0,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    s.workload.as_mut().unwrap().queries[0].stddev_time_ms = Some(1.0);
    let after = {
        let snapshot = later(s.clone());
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let verify = |after: &culprit_core::Report| {
        culprit_core::verification::compare_reports(&before, after, &[finding.id.to_string()]).findings[0].status
    };
    assert_eq!(verify(&after), culprit_core::VerifyStatus::Fixed);
    assert!(
        {
            let report: &culprit_core::Report = &after;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_since_in(
                report,
                &previous,
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .unwrap()
        .fixed
        .iter()
        .any(|f| f.id == finding.id.as_str())
    );
    // A known unrelated query must never stand in for the affected statement's missing measurements.
    s.workload.as_mut().unwrap().queries[0].stddev_time_ms = None;
    s.workload.as_mut().unwrap().queries[1].executions = 1000.0;
    s.workload.as_mut().unwrap().queries[1].stddev_time_ms = Some(1.0);
    let after = {
        let snapshot = later(s.clone());
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(verify(&after), culprit_core::VerifyStatus::Unknown);
    assert!(
        !{
            let report: &culprit_core::Report = &after;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_since_in(
                report,
                &previous,
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .unwrap()
        .fixed
        .iter()
        .any(|f| f.id == finding.id.as_str())
    );
    s.workload.as_mut().unwrap().queries[0].stddev_time_ms = Some(1.0);
    crate::check_analysis::record(&mut s, "workload", SourceState::Partial, Some("Not every role was visible"));
    assert_eq!(
        verify(&{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }),
        culprit_core::VerifyStatus::Unknown
    );
}

#[test]
fn incomplete_statement_timeline_cannot_verify_a_disappearing_regression() {
    use culprit_core::{VerifyStatus, verification::compare_reports};
    use culprit_model::workload::QueryTrend;
    #[derive(Debug)]
    enum Missing {
        Duration,
        Executions,
        Trend,
        Statement,
    }
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.server.started_at = None;
    let workload = snapshot.workload.as_mut().unwrap();
    workload.queries.truncate(2);
    let timeline = workload.timeline.as_mut().unwrap();
    timeline.end = timeline.starts[4].clone();
    timeline.starts.truncate(4);
    timeline.time_ms = vec![Some(2_000.0), Some(2_000.0), Some(20_000.0), Some(20_000.0)];
    timeline.executions = vec![Some(200.0); 4];
    for (query, sql) in workload.queries.iter_mut().zip(["SELECT id FROM shop.orders", "SELECT id FROM shop.items"]) {
        query.text = sql.into();
        query.plan = None;
        query.plans.clear();
        query.first_seen = None;
        query.last_seen = None;
        query.executions = 400.0;
        query.total_time_ms = 22_000.0;
        query.mean_time_ms = 55.0;
        query.trend = Some(QueryTrend {
            time_ms: vec![Some(1_000.0), Some(1_000.0), Some(10_000.0), Some(10_000.0)],
            executions: vec![Some(100.0); 4],
        });
    }
    let affected = workload.queries[0].id.clone();
    let measured = workload.queries[1].id.clone();
    let before = {
        let snapshot = snapshot.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let targets = [format!("regression:{affected}"), format!("regression:{measured}")];
    assert!(targets.iter().all(|id| before.findings.iter().any(|finding| finding.id.as_str() == id)));

    for missing in [Missing::Duration, Missing::Executions, Missing::Trend, Missing::Statement] {
        let mut next = later(snapshot.clone());
        let queries = &mut next.workload.as_mut().unwrap().queries;
        queries[1].trend.as_mut().unwrap().time_ms = vec![Some(1_000.0); 4];
        match missing {
            Missing::Duration => queries[0].trend.as_mut().unwrap().time_ms[3] = None,
            Missing::Executions => queries[0].trend.as_mut().unwrap().executions[3] = None,
            Missing::Trend => queries[0].trend = None,
            Missing::Statement => {
                queries.remove(0);
            }
        }
        let after = {
            let snapshot = next;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(targets.iter().all(|id| after.findings.iter().all(|finding| finding.id.as_str() != id)));
        let verification = compare_reports(&before, &after, &targets);
        assert_eq!(verification.findings[0].status, VerifyStatus::Unknown, "{missing:?}");
        assert_eq!(verification.findings[1].status, VerifyStatus::Fixed);
        let assessment = after.assessments.iter().find(|assessment| assessment.check == "regression").unwrap();
        assert_eq!(assessment.assessed_queries, [measured.as_str()]);
        if matches!(missing, Missing::Statement) {
            assert_eq!(assessment.status, CheckStatus::Assessed);
            assert!(assessment.reason.is_none());
        } else {
            assert_eq!(assessment.status, CheckStatus::InsufficientEvidence);
        }
    }
}

#[test]
fn complete_settings_and_catalogs_are_assessed_without_overriding_the_report() {
    let mut s = snapshot();
    crate::check_analysis::record(&mut s, "settings", SourceState::Collected, None);
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Settings],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
    crate::check_analysis::record(&mut s, "settings", SourceState::Partial, Some("Some settings were not visible"));
    assert!(!matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[Requirement::Settings],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
    let mut complete = snapshot();
    // An overlap assessment also needs a week of usage from every member that serves reads.
    complete.set_index_usage_scope(Some(culprit_core::operations::IndexUsageScope::AllReadMembers));
    complete.server.started_at = Some("2026-10-01T12:00:00Z".into());
    complete.taken_at = "2026-10-11T12:00:00Z".into();
    complete.pressure.get_or_insert_with(Default::default).uptime_hours = Some(240.0);
    let report = {
        let snapshot = complete;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    for check in ["duplicate-index", "unindexed-fk", "overlapping-index"] {
        assert!(report.assessments.iter().find(|a| a.check == check).unwrap().reason.is_none(), "{check}");
    }
}

#[test]
fn schema_and_setting_changes_really_verify_with_natural_assessments() {
    let mut original: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    original.tables[0].is_heap = Some(true);
    for check in ["heap-table", "config"] {
        let before = {
            let snapshot = original.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let finding = before
            .findings
            .iter()
            .find(|f| f.check == check && (check != "config" || f.id == "config:cost-threshold-for-parallelism"))
            .unwrap();
        let mut s = original.clone();
        if check == "heap-table" {
            s.tables.iter_mut().find(|t| t.qualified() == finding.subject.name).unwrap().is_heap = Some(false);
        } else {
            s.settings.iter_mut().find(|s| s.name == "cost threshold for parallelism").unwrap().value = "50".into();
        }
        let after = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let verification = culprit_core::verification::compare_reports(&before, &after, &[finding.id.to_string()]);
        assert_eq!(
            verification.findings[0].status,
            culprit_core::VerifyStatus::Fixed,
            "{check}: {:?}",
            verification.findings[0].note
        );
    }
}

fn snapshot_with_slow_file() -> Snapshot {
    use culprit_model::{RedactionStamps, SensitiveKind};

    let mut s = snapshot();
    s.pressure.get_or_insert_default().files = vec![culprit_model::resources::FileIo {
        context: culprit_model::resources::FileIoContext {
            replica_id: Some("file-replica-canary".into()),
            ..culprit_model::resources::FileIoContext::STORAGE
        },
        name: "/private/file-path-canary/data.db".into(),
        name_token: None,
        kind: culprit_model::FileKind::Data,
        database: Some(s.server.database.to_ascii_uppercase()),
        reads: 5000.0,
        read_ms: Some(250_000.0),
        read_bytes: Some(5000.0 * 8192.0),
        writes: 0.0,
        write_ms: Some(0.0),
        write_bytes: Some(0.0),
        scope: Some(culprit_model::resources::FileScope::Database),
        stats_reset: Some("file-epoch-canary".into()),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: None,
    }];
    // A native scan binds the entire file population to its snapshot, including
    // the selected database and any native replica/reset labels.
    let mut entries = std::collections::BTreeMap::new();
    culprit_core::redact::visit_snapshot_sensitive(&s, &mut |kind, raw| {
        let token = super::fixture_file_token(&format!("{kind:?}:{raw}"));
        entries.insert((kind, raw.to_owned()), token);
    });
    let file = &mut s.pressure.as_mut().unwrap().files[0];
    file.name_token = Some(entries[&(SensitiveKind::FilePath, file.name.clone())].clone());
    s.redaction_stamps = Some(RedactionStamps::from_entries(entries));
    s
}

#[test]
fn sharing_file_evidence_keeps_finding_links_without_the_path() {
    let s = snapshot_with_slow_file();
    let original = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let finding = original.findings.iter().find(|f| f.check == "slow-storage").unwrap();
    let redacted = {
        let snapshot: &culprit_core::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        culprit_core::redact::redact_snapshot_in(&culprit_core::ResolvedSnapshot::resolve(snapshot, &roster).unwrap())
            .unwrap()
    };
    let shared = {
        let snapshot: Snapshot = serde_json::from_slice(&serde_json::to_vec(&redacted).unwrap()).unwrap();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let linked = shared
        .findings
        .iter()
        .find(|f| f.id == finding.id.as_str())
        .expect("shared links still open the original finding");
    let reference = shared.snapshot.pressure.as_ref().unwrap().files[0].reference();
    assert!(
        linked.facts.storage_files.contains(&reference),
        "shared finding evidence still refers to its displayed source row"
    );
    let identities = culprit_model::resources::StorageIdentities::new(&s.server.database, s.redaction_stamps.as_ref());
    let original_file = &s.pressure.as_ref().unwrap().files[0];
    let key = identities.key(&original_file.reference()).unwrap();
    assert_eq!(culprit_model::signals::file_reference_key(&reference).unwrap(), key);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&s.server.engine)).unwrap();
    let source = culprit_core::ResolvedSnapshot::resolve(&s, &roster).unwrap();
    let published = culprit_core::redact::redact_finding_in(finding, &source).unwrap();
    let admitted = culprit_core::ResolvedReport::resolve(&original, &roster).unwrap();
    let report = culprit_workspace::presentation::disclosure::report(&admitted).unwrap();
    let row = report.findings.iter().find(|f| f.check == "slow-storage").unwrap();
    assert_eq!(row.facts.storage_files, published.facts.storage_files);
    assert_eq!(published.facts.storage_files, [reference]);
    let mut forged = original_file.reference();
    forged.name_token = Some(super::fixture_file_token("another-file"));
    assert!(identities.key(&forged).is_none());
    let mut unbound = original_file.reference();
    unbound.context.replica_id = Some("unbound-replica".into());
    assert!(identities.key(&unbound).is_none());
    let shared_again = {
        let snapshot = {
            let snapshot: &culprit_core::SnapshotDraft = &redacted;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            culprit_core::redact::redact_snapshot_in(
                &culprit_core::ResolvedSnapshot::resolve(snapshot, &roster).unwrap(),
            )
            .unwrap()
        };
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(shared_again.findings.iter().any(|f| f.id == finding.id.as_str()), "repeated sharing preserves the link");
    for wire in [
        serde_json::to_string(&shared).unwrap(),
        serde_json::to_string(&shared_again).unwrap(),
        serde_json::to_string(&published).unwrap(),
    ] {
        for marker in ["file-path-canary", "file-replica-canary", "file-epoch-canary"] {
            assert!(!wire.contains(marker), "leaked {marker}");
        }
    }
}

#[test]
fn mismatched_file_claim_cannot_become_authoritative_through_shared_replay() {
    let mut snapshot = snapshot_with_slow_file();
    let forged = super::fixture_file_token("another-file");
    snapshot.pressure.as_mut().unwrap().files[0].name_token = Some(forged.clone());
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let source = culprit_core::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(&source).unwrap();
    let file = &shared.pressure.as_ref().unwrap().files[0];
    assert_ne!(file.name, forged.as_str());
    assert!(file.name_token.is_none());
    let replay: Snapshot = serde_json::from_slice(&serde_json::to_vec(&shared).unwrap()).unwrap();
    for input in [snapshot, replay] {
        let report = culprit_core::analysis::analyze_admitted(input, &[], &roster, owner).unwrap();
        assert!(report.findings.iter().all(|finding| finding.check != "slow-storage"));
    }
}

#[test]
fn detached_report_entry_points_clear_tokens_from_both_replay_copies() {
    use culprit_workspace::{AgentAccess, NewConnection, Workspace, reports};

    let snapshot = snapshot_with_slow_file();
    let roster =
        Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap());
    let engine = roster.require(&snapshot.server.engine).unwrap();
    let file = &snapshot.pressure.as_ref().unwrap().files[0];
    let token = file.name_token.clone().unwrap();
    let mut report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
    let finding_id = report.findings.iter().find(|f| f.check == "slow-storage").unwrap().id.clone();
    let evidence = report.evidence.as_mut().unwrap();
    let mut collected = evidence.input.clone();
    collected.pressure.as_mut().unwrap().files[0].name = "/data/different-file.db".into();
    evidence.collected = Some(collected);

    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("detached.json");
    let ws = Workspace::create_in(
        home.path().join("workspace"),
        roster,
        Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap();
    std::fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();

    let (selected_report, linked) =
        ws.reports().select_from_file(&path, |view| Ok(view.finding_index(finding_id.as_str()))).unwrap();
    assert!(linked.is_none());
    for detached in [ws.reports().analyze_file(&path).unwrap(), selected_report] {
        assert!(detached.findings.iter().all(|finding| finding.id != finding_id));
        assert!(detached.findings.iter().all(|finding| finding.check != "slow-storage"));
        let evidence = detached.evidence.unwrap();
        for snapshot in [&detached.snapshot, &*evidence.input, evidence.collected.as_deref().unwrap()] {
            assert!(snapshot.pressure.as_ref().unwrap().files[0].name_token.is_none());
        }
    }

    // A trusted publication can mint route tokens on the analysis input. It cannot confer
    // authority on the token carried by the imported file, even when both copies agree.
    let evidence = report.evidence.as_mut().unwrap();
    let mut collected = evidence.input.clone();
    collected.pressure.as_mut().unwrap().files[0].reads += 1.0;
    evidence.collected = Some(collected);
    let name = "orders";
    ws.connections()
        .add(NewConnection {
            name: name.into(),
            input: "postgres://localhost/demo".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    reports::save_for_connection(&ws, name, &report).unwrap();
    ws.set_agent_access(name, AgentAccess::Stats).unwrap();
    let route = ws.agent_read(name).unwrap();
    let owned = route.report(None, None).unwrap().unwrap();
    let finding = owned.findings.iter().find(|f| f.check == "slow-storage").unwrap();
    let masker = route.identity_masker();
    let published_id = culprit_workspace::presentation::mask::mask_finding_id_for_redaction(finding, &masker);
    let path_name = &owned.snapshot.pressure.as_ref().unwrap().files[0].name;
    let route_token = masker.stamp(culprit_model::SensitiveKind::FilePath, path_name).unwrap();
    assert_ne!(route_token, token);
    assert_ne!(finding.id, finding_id);
    assert!(
        route
            .select_report_finding(
                None,
                None,
                finding_id.as_str(),
                culprit_model::error::Error::not_found("stale finding")
            )
            .is_err()
    );
    let (selected, index) = route
        .select_report_finding(None, None, &published_id, culprit_model::error::Error::not_found("fixture finding"))
        .unwrap()
        .unwrap();
    assert_eq!(selected.findings[index].id, finding.id);
    let active_id = finding.id.clone();
    for scoped in [owned, selected] {
        assert!(scoped.findings.iter().any(|finding| finding.id == active_id));
        let evidence = scoped.evidence.unwrap();
        for snapshot in [&scoped.snapshot, &*evidence.input] {
            assert_eq!(snapshot.pressure.as_ref().unwrap().files[0].name_token.as_ref(), Some(&route_token));
        }
        let collected = evidence.collected.unwrap();
        assert!(collected.redaction_stamps.is_none());
        assert!(collected.pressure.as_ref().unwrap().files[0].name_token.is_none());
    }
}

#[test]
fn measured_zero_jit_and_wal_verify_but_missing_costs_do_not() {
    for check in ["jit-overhead", "log-volume"] {
        let mut s = snapshot();
        let w = s.workload.as_mut().unwrap();
        w.queries.truncate(1);
        let q = &mut w.queries[0];
        q.text = "UPDATE public.orders SET status = 'ready' WHERE id = 1".into();
        q.executions = 1000.0;
        q.mean_time_ms = 100.0;
        q.total_time_ms = 100_000.0;
        q.rows = Some(1000.0);
        q.costs = Some(culprit_core::QueryCosts {
            jit_ms: Some(60_000.0),
            jit_functions: Some(1000.0),
            log_bytes: Some(10_000_000_000.0),
            log_share: Some(0.8),
            ..Default::default()
        });
        let before = {
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let finding = before.findings.iter().find(|f| f.check == check).expect(check);
        let previous = {
            let report: &culprit_core::Report = &before;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_in(
                report,
                None,
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let costs = s.workload.as_mut().unwrap().queries[0].costs.as_mut().unwrap();
        costs.jit_ms = Some(0.0);
        costs.jit_functions = Some(0.0);
        costs.log_bytes = Some(0.0);
        costs.log_share = Some(0.0);
        let after = {
            let snapshot = later(s.clone());
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let verify = |after: &culprit_core::Report| {
            culprit_core::verification::compare_reports(&before, after, &[finding.id.to_string()]).findings[0].status
        };
        assert_eq!(verify(&after), culprit_core::VerifyStatus::Fixed, "{check}");
        assert!(
            {
                let report: &culprit_core::Report = &after;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                culprit_core::analysis::digest_since_in(
                    report,
                    &previous,
                    100,
                    0,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_core::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap()
            .fixed
            .iter()
            .any(|f| f.id == finding.id.as_str()),
            "{check}"
        );
        s.workload.as_mut().unwrap().queries[0].costs = None;
        assert_eq!(
            verify(&{
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }),
            culprit_core::VerifyStatus::Unknown,
            "{check}"
        );
    }
}

#[test]
fn zero_waits_verify_only_the_category_actually_measured() {
    use culprit_model::waits::{QueryWaitCoverage, WaitClass};
    for (check, class) in [("lock-time", WaitClass::Lock), ("network-wait", WaitClass::Network)] {
        let category = class.category();
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        s.settings.clear();
        let w = s.workload.as_mut().unwrap();
        w.queries.truncate(1);
        let q = &mut w.queries[0];
        q.executions = 1000.0;
        q.total_time_ms = 100_000.0;
        q.mean_time_ms = 100.0;
        q.spread = None;
        q.waits_coverage = None;
        q.waits = vec![culprit_core::WaitStat {
            mechanism: None,
            category: category.into(),
            wait_type: None,
            wait_ms: Some(80_000.0),
            tasks: None,
        }];
        w.total_time_ms = q.total_time_ms;
        let before = {
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let finding = before.findings.iter().find(|f| f.check == check).expect(check);
        let previous = {
            let report: &culprit_core::Report = &before;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_in(
                report,
                None,
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let verify = |after: &culprit_core::Report| {
            culprit_core::compare_reports(&before, after, &[finding.id.to_string()]).findings[0].status
        };
        s.workload.as_mut().unwrap().queries[0].waits[0].wait_ms = Some(0.0);
        assert_eq!(
            verify(&{
                let snapshot = s.clone();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }),
            culprit_core::VerifyStatus::Unknown,
            "an unqualified zero row does not prove a fix"
        );
        s.workload.as_mut().unwrap().queries[0].waits_coverage =
            Some(QueryWaitCoverage { classes: vec![class], complete: true });
        let after = {
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert_eq!(verify(&after), culprit_core::VerifyStatus::Fixed, "{check}");
        assert!(
            {
                let report: &culprit_core::Report = &after;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                culprit_core::analysis::digest_since_in(
                    report,
                    &previous,
                    100,
                    0,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_core::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .since
            .unwrap()
            .fixed
            .iter()
            .any(|f| f.id == finding.id.as_str())
        );
        s.workload.as_mut().unwrap().queries[0].waits[0].category = "IO".into();
        s.workload.as_mut().unwrap().queries[0].waits_coverage =
            Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
        assert_eq!(
            verify(&{
                let snapshot = s.clone();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }),
            culprit_core::VerifyStatus::Unknown
        );
        s.workload.as_mut().unwrap().queries[0].waits[0].category = category.into();
        s.workload.as_mut().unwrap().queries[0].waits_coverage =
            Some(QueryWaitCoverage { classes: vec![class], complete: true });
        crate::check_analysis::record(&mut s, "query_waits", SourceState::Partial, Some("Capture was disabled"));
        assert_eq!(
            verify(&{
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }),
            culprit_core::VerifyStatus::Unknown
        );
    }
}

#[test]
fn cached_grant_changes_and_eviction_do_not_prove_current_pressure_recovery() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    super::native_inputs::cached_grant(&mut snapshot);
    let before = {
        let snapshot = snapshot.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let finding = before.findings.iter().find(|finding| finding.check == "memory-grant").unwrap();
    assert_eq!(finding.actionability, culprit_model::finding::Actionability::Information);
    assert!(finding.queries.is_empty());
    let previous = {
        let report: &culprit_core::Report = &before;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::digest_in(
            report,
            None,
            100,
            0,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let verify = |after: &culprit_core::Report| {
        culprit_core::compare_reports(&before, after, &[finding.id.to_string()]).findings[0].status
    };
    let row = &mut snapshot.pressure.as_mut().unwrap().native.grants[0].observations[0];
    row.last_grant_kibibytes = Some("0".into());
    row.last_used_kibibytes = Some("0".into());
    row.min_grant_kibibytes = Some("0".into());
    row.min_used_kibibytes = Some("0".into());
    assert_eq!(
        verify(&{
            let snapshot = snapshot.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }),
        culprit_core::VerifyStatus::StillPresent,
        "one balanced last execution cannot erase native lifetime imbalance"
    );
    let row = &mut snapshot.pressure.as_mut().unwrap().native.grants[0].observations[0];
    row.total_grant_kibibytes = Some("0".into());
    row.total_used_kibibytes = Some("0".into());
    row.max_grant_kibibytes = Some("0".into());
    row.max_used_kibibytes = Some("0".into());
    let after = {
        let snapshot = snapshot.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        verify(&after),
        culprit_core::VerifyStatus::Unknown,
        "changed native lifetime totals need identity/reset qualification and contemporary pressure evidence"
    );
    assert!(
        !{
            let report: &culprit_core::Report = &after;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_since_in(
                report,
                &previous,
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .unwrap()
        .fixed
        .iter()
        .any(|entry| entry.id == finding.id.as_str())
    );
    snapshot.pressure.as_mut().unwrap().native.grants.clear();
    let after = {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(verify(&after), culprit_core::VerifyStatus::Unknown);
    assert!(
        !{
            let report: &culprit_core::Report = &after;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::digest_since_in(
                report,
                &previous,
                100,
                0,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .since
        .unwrap()
        .fixed
        .iter()
        .any(|entry| entry.id == finding.id.as_str())
    );
}

#[test]
fn a_read_is_established_by_its_recorded_outcome_never_by_a_payload_or_a_note() {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let (missing, tuning) = (Requirement::Source("missing_indexes"), Requirement::Source("tuning"));
    // The demo read its missing-index suggestions; it recorded no tuning read.
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[missing],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[tuning],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    // A payload doesn't say it was read in full, and a note is prose, not a failure.
    s.tuning = Some(Default::default());
    s.notes.push(CollectorNote {
        collector: "tuning".into(),
        message: culprit_model::LocalizedText::raw("Read 3 recommendations."),
        table: None,
    });
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[tuning],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    let outcome = |state, reason: Option<&str>| SourceOutcome {
        source: culprit_model::SourceId::parse("missing_indexes").expect("a valid source identifier"),
        state,
        reason: (reason.map(str::to_string)).map(culprit_model::LocalizedText::raw),
    };
    s.sources.retain(|o| o.source != "missing_indexes");
    s.sources.push(outcome(SourceState::Partial, Some("Some requests could not be read")));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[missing],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    s.sources.retain(|o| o.source != "missing_indexes");
    s.sources.push(outcome(SourceState::Unavailable, Some("VIEW SERVER STATE was denied")));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[missing],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Unavailable(_)
    ));
    // Read and empty: nothing to suggest is a clean result.
    s.missing_indexes.clear();
    s.sources.retain(|o| o.source != "missing_indexes");
    s.sources.push(outcome(SourceState::Empty, None));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[missing],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Available
    ));
}

#[test]
fn failed_statement_detail_sources_prevent_clean_assessments() {
    use culprit_core::source_id;
    for (measure, source) in [
        (QueryMeasure::Failures, culprit_model::coverage::sources::QUERY_COSTS),
        (QueryMeasure::Failures, culprit_model::coverage::sources::QUERY_ERRORS),
        (QueryMeasure::Planning, culprit_model::coverage::sources::QUERY_COSTS),
        (QueryMeasure::Jit, culprit_model::coverage::sources::QUERY_COSTS),
        (QueryMeasure::LogBytes, culprit_model::coverage::sources::QUERY_COSTS),
        (QueryMeasure::Histograms, culprit_model::coverage::sources::HISTOGRAMS),
    ] {
        let mut s = snapshot();
        s.histograms = Some(Vec::new());
        s.sources = vec![SourceOutcome {
            source: culprit_model::SourceId::parse(source).unwrap(),
            state: SourceState::Partial,
            reason: Some(culprit_model::LocalizedText::raw("Statement detail query timed out.")),
        }];
        assert!(
            matches!(
                {
                    let snapshot: &culprit_core::SnapshotDraft = &s;
                    let roster =
                        culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                    let owner = roster.require(&snapshot.server.engine).unwrap();
                    culprit_core::analysis::evidence::assess_in(
                        &[Requirement::Query(measure)],
                        snapshot,
                        culprit_model::engine_access::EngineAccess::admitted(owner),
                    )
                },
                CheckEvidence::Insufficient(_)
            ),
            "{measure:?} with failed {source}"
        );
    }
}

#[test]
fn negative_wait_assessments_require_the_requested_class_even_when_positive_waits_exist() {
    use culprit_core::{WaitStat, source_id};
    use culprit_model::{
        waits::{QueryWaitCoverage, WaitClass},
        workload::Spread,
    };
    let mut s = snapshot();
    crate::check_analysis::record(&mut s, culprit_model::coverage::sources::WORKLOAD, SourceState::Collected, None);
    crate::check_analysis::record(&mut s, culprit_model::coverage::sources::QUERY_WAITS, SourceState::Collected, None);
    let queries = &mut s.workload.as_mut().unwrap().queries;
    queries.truncate(1);
    queries[0].spread = None;
    queries[0].waits =
        vec![WaitStat { mechanism: None, category: "IO".into(), wait_type: None, wait_ms: Some(100.0), tasks: None }];
    queries[0].waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
    let requirement = Requirement::Query(QueryMeasure::Waits(WaitClass::Lock));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[requirement],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));

    let query = &mut s.workload.as_mut().unwrap().queries[0];
    query.waits.push(WaitStat {
        mechanism: None,
        category: "Lock".into(),
        wait_type: None,
        wait_ms: Some(5.0),
        tasks: None,
    });
    query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: false });
    assert!(
        matches!(
            {
                let snapshot: &culprit_core::SnapshotDraft = &s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::evidence::assess_in(
                    &[requirement],
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            },
            CheckEvidence::Insufficient(_)
        ),
        "a lower bound cannot clear a threshold"
    );

    let query = &mut s.workload.as_mut().unwrap().queries[0];
    query.waits.clear();
    query.waits_coverage.as_mut().unwrap().complete = true;
    assert!(
        matches!({ let snapshot: &culprit_core::SnapshotDraft = &s; let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap(); let owner = roster.require(&snapshot.server.engine).unwrap(); culprit_core::analysis::evidence::assess_in(&[requirement], snapshot, culprit_model::engine_access::EngineAccess::admitted(owner)) }, CheckEvidence::Queries { assessed, reason: None } if assessed.len() == 1)
    );

    let query = &mut s.workload.as_mut().unwrap().queries[0];
    query.waits_coverage = None;
    query.spread = Some(Spread { lock_ms: Some(0.0), ..Default::default() });
    assert!(
        matches!(
            {
                let snapshot: &culprit_core::SnapshotDraft = &s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::evidence::assess_in(
                    &[requirement],
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            },
            CheckEvidence::Insufficient(_)
        ),
        "a native timer can cover a subset of the lock class"
    );

    crate::check_analysis::record(
        &mut s,
        culprit_model::coverage::sources::QUERY_WAITS,
        SourceState::Partial,
        Some("Wait source is partial"),
    );
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[requirement],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
}

#[test]
fn missing_unavailable_and_independent_quantile_populations_never_become_clean_variation_assessments() {
    use culprit_core::source_id;
    use culprit_model::workload::{
        DistributionPopulation, RuntimeDistribution, RuntimeDistributionIssue, RuntimeDistributionOrigin,
        RuntimeQuantile, Spread,
    };
    let mut s = snapshot();
    crate::check_analysis::record(&mut s, culprit_model::coverage::sources::WORKLOAD, SourceState::Collected, None);
    let queries = &mut s.workload.as_mut().unwrap().queries;
    queries.truncate(1);
    queries[0].plans.clear();
    queries[0].spread = Some(Spread { lock_ms: Some(100.0), ..Default::default() });
    let requirement = Requirement::Query(QueryMeasure::ParameterSpread);
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[requirement],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    let spread = s.workload.as_mut().unwrap().queries[0].spread.as_mut().unwrap();
    spread.distributions.push(RuntimeDistribution::unavailable(
        "native.histogram",
        RuntimeDistributionOrigin::NativeHistogram,
        RuntimeDistributionIssue::ReadUnavailable,
    ));
    assert!(matches!(
        {
            let snapshot: &culprit_core::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::evidence::assess_in(
                &[requirement],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        },
        CheckEvidence::Insufficient(_)
    ));
    let observed = RuntimeDistribution {
        source: "retained.runs".into(),
        origin: RuntimeDistributionOrigin::CapturedRuns,
        population: DistributionPopulation::CapturedSamples { sample_count: culprit_model::Counter::new(100) },
        p50: Some(RuntimeQuantile::sample(1.0)),
        p95: None,
        p99: Some(RuntimeQuantile::sample(2.0)),
        histogram: Vec::new(),
        issue: None,
    };
    s.workload.as_mut().unwrap().queries[0].spread.as_mut().unwrap().distributions.push(observed);
    assert!(
        matches!({ let snapshot: &culprit_core::SnapshotDraft = &s; let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap(); let owner = roster.require(&snapshot.server.engine).unwrap(); culprit_core::analysis::evidence::assess_in(&[requirement], snapshot, culprit_model::engine_access::EngineAccess::admitted(owner)) }, CheckEvidence::Queries { assessed, reason: None } if assessed.len() == 1)
    );
    let distribution = &mut s.workload.as_mut().unwrap().queries[0].spread.as_mut().unwrap().distributions[1];
    distribution.p50 = None;
    let mut separate = distribution.clone();
    separate.source = "other.retained.runs".into();
    separate.p50 = Some(RuntimeQuantile::sample(1.0));
    separate.p99 = None;
    s.workload.as_mut().unwrap().queries[0].spread.as_mut().unwrap().distributions.push(separate);
    assert!(
        matches!(
            {
                let snapshot: &culprit_core::SnapshotDraft = &s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::evidence::assess_in(
                    &[requirement],
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            },
            CheckEvidence::Insufficient(_)
        ),
        "quantiles may not be joined across observations"
    );
}
