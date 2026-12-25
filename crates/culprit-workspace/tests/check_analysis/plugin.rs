//! A check defined outside the crate, using only the public API, behaves exactly like a built-in one.

use std::sync::Arc;

use culprit_core::{Check, Finding, SnapshotDraft as Snapshot};
use culprit_model::{
    Capability, Fix, Metric, Severity, Unit,
    finding::{Category, CheckInfo, Confidence, Impact, Subject, SubjectKind},
};

struct BigTables;

impl Check for BigTables {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: culprit_model::CheckId::parse("acme.big-table").expect("declared check ID"),
            title: "Tables over a million rows".into(),
            category: Category::Maintenance,
            engines: vec![culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::MSSQL],
            requires: vec![Capability::TableStats],
            description: "Team policy: tables this big need a retention plan.".into(),
        }
    }

    fn run_in(
        &self,
        snapshot: &Snapshot,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        snapshot
            .tables
            .iter()
            .filter(|t| t.rows.unwrap_or(0.0) >= 1_000_000.0)
            .map(|t| {
                culprit_model::finding::Finding {
                    id: culprit_model::FindingId::try_from(format!("acme.big-table:{}", t.qualified())).unwrap(),
                    check: culprit_model::CheckId::parse("acme.big-table").unwrap(),
                    category: Category::Maintenance,
                    severity: Severity::Medium,
                    actionability: Default::default(),
                    confidence: Confidence::High,
                    title: format!("{} has no retention plan", t.name),
                    summary: "Our policy asks for one above a million rows.".into(),
                    subject: Subject { kind: SubjectKind::Table, name: t.qualified() },
                    impact: Impact { score: 99.0, label: "Policy".into(), ..Default::default() },
                    metrics: vec![Metric::new("Rows", t.rows.unwrap_or(0.0), Unit::Rows)],
                    queries: Vec::new(),
                    fix: Some(Fix { summary: "Add a purge job.".into(), sql: None, cost: None }),
                    verify: Vec::new(),
                    verification_basis: Default::default(),
                    caveats: Vec::new(),
                    last_seen: None,
                    inactive: false,
                    facts: Default::default(),
                }
                .into()
            })
            .collect()
    }
}

struct NeedsQueryStore;

impl Check for NeedsQueryStore {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: culprit_model::CheckId::parse("acme.qs-only").expect("declared check ID"),
            title: "Something only Query Store can answer".into(),
            category: Category::Queries,
            engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
            requires: vec![Capability::IntervalHistory],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        _: &Snapshot,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        panic!("a locked check must never run");
    }
}

fn demo_snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).expect("fixture is a snapshot")
}

#[test]
fn plugged_in_checks_run_rank_and_lock_like_built_ins() {
    let extra: Vec<Arc<dyn Check>> = vec![Arc::new(BigTables), Arc::new(NeedsQueryStore)];
    let report = {
        let snapshot = demo_snapshot();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &extra, &roster, owner).unwrap()
    };

    let first = &report.findings[0];
    assert_eq!(first.id, "acme.big-table:public.orders", "a high-scoring plugged-in finding ranks first");
    assert!(report.summary.opportunities as usize >= 2);
    assert!(
        report.locked.iter().any(|l| l.check.id == "acme.qs-only" && l.missing == vec![Capability::IntervalHistory])
    );

    let ids = &report.provenance.pipeline.checks;
    assert!(ids.contains(&"acme.big-table".to_string()) && ids.contains(&"missing-index".to_string()));
}

#[test]
fn a_plugged_in_check_cannot_replace_a_built_in_id() {
    struct Impostor;
    impl Check for Impostor {
        fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
            culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
        }

        fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
            CheckInfo {
                id: culprit_model::CheckId::parse("unused-index").expect("declared check ID"),
                title: "Impostor".into(),
                category: Category::Indexes,
                engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
                requires: Vec::new(),
                description: String::new(),
            }
        }
        fn run_in(
            &self,
            _: &Snapshot,
            _engine: culprit_model::engine_access::EngineAccess,
            _plans: culprit_model::engine_access::CheckPlans<'_>,
        ) -> Vec<Finding> {
            panic!("an impostor must never run");
        }
    }
    let extra: Vec<Arc<dyn Check>> = vec![Arc::new(Impostor)];
    let report = {
        let snapshot = demo_snapshot();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &extra, &roster, owner).unwrap()
    };
    assert!(report.findings.iter().all(|f| f.title != "Impostor"));
    assert_eq!(report.provenance.pipeline.checks.iter().filter(|id| id.as_str() == "unused-index").count(), 1);
}

#[test]
fn a_refinement_extension_records_exactly_the_findings_it_changes() {
    use culprit_core::analysis::pipeline::{Pipeline, Refine};
    use culprit_model::refinement::{PresentationAspect, RefinementDecision, RefinementOutcome};

    struct TeamRule;
    impl Refine for TeamRule {
        fn name(&self) -> &str {
            "acme.database-names"
        }

        fn refine_traced_in(
            &self,
            snapshot: &Snapshot,
            findings: &mut Vec<Finding>,
            _: culprit_model::engine_access::EngineAccess,
            _: culprit_model::CheckEngines<'_>,
        ) -> Vec<RefinementDecision> {
            findings
                .iter_mut()
                .filter(|finding| finding.check == "acme.big-table")
                .map(|finding| {
                    finding.title = format!("{} in {}", finding.title, snapshot.server.database);
                    RefinementDecision {
                        rule: self.name().into(),
                        finding: finding.id.to_string(),
                        outcome: RefinementOutcome::Presentation { aspect: PresentationAspect::DatabaseNaming },
                        queries: vec![],
                        tables: vec![finding.subject.name.clone()],
                    }
                })
                .collect()
        }
    }

    let snapshot = demo_snapshot();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let report = Pipeline::builtin()
        .with_check_in(Arc::new(BigTables), culprit_model::CheckEngines::Admitted(&roster))
        .with_refine(Arc::new(TeamRule))
        .run_admitted(snapshot, &roster, owner)
        .unwrap();

    let renamed = report.findings.iter().filter(|f| f.check == "acme.big-table").collect::<Vec<_>>();
    assert!(renamed.len() >= 2);
    let decisions = report.refinement.iter().filter(|d| d.rule == TeamRule.name()).collect::<Vec<_>>();
    assert_eq!(decisions.len(), renamed.len());
    for finding in renamed {
        assert!(finding.title.ends_with(&format!(" in {}", report.snapshot.server.database)));
        let decision = decisions.iter().find(|d| d.finding == finding.id.as_str()).unwrap();
        assert_eq!(decision.tables.as_slice(), std::slice::from_ref(&finding.subject.name));
        assert_eq!(decision.outcome, RefinementOutcome::Presentation { aspect: PresentationAspect::DatabaseNaming });
    }
    let saved: culprit_core::Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(saved.refinement, report.refinement);
}

#[test]
fn plugin_checks_preserve_version_and_do_not_suppress_heavy_query_without_explicit_opt_in() {
    struct ObservationalQueryPolicy;
    impl Check for ObservationalQueryPolicy {
        fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
            culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
        }

        fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
            CheckInfo {
                id: culprit_model::CheckId::parse("acme.query-tag-audit").expect("declared check ID"),
                title: "Queries missing caller tags".into(),
                category: Category::Queries,
                engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
                requires: vec![Capability::TableStats],
                description: "Flags queries lacking caller metadata.".into(),
            }
        }
        fn version(&self) -> Option<&str> {
            Some("2.4.1")
        }
        fn run_in(
            &self,
            snapshot: &Snapshot,
            _engine: culprit_model::engine_access::EngineAccess,
            _plans: culprit_model::engine_access::CheckPlans<'_>,
        ) -> Vec<Finding> {
            snapshot
                .queries()
                .iter()
                .map(|q| {
                    culprit_model::finding::Finding {
                        id: culprit_model::FindingId::try_from(format!("acme.query-tag-audit:{}", q.id)).unwrap(),
                        check: culprit_model::CheckId::parse("acme.query-tag-audit").unwrap(),
                        category: Category::Queries,
                        severity: Severity::Low,
                        actionability: Default::default(),
                        confidence: Confidence::High,
                        title: format!("Query {} lacks caller tag", q.id),
                        summary: "Caller tag comment is missing.".into(),
                        subject: Subject { kind: SubjectKind::Query, name: q.id.clone() },
                        impact: Impact {
                            score: 10.0,
                            label: "Policy".into(),
                            db_time_share: Some(1.0),
                            ..Default::default()
                        },
                        metrics: Vec::new(),
                        queries: vec![culprit_model::finding::QueryRef {
                            id: q.id.clone(),
                            plan_node: None,
                            note: None,
                        }],
                        fix: None,
                        verify: Vec::new(),
                        verification_basis: Default::default(),
                        caveats: Vec::new(),
                        last_seen: None,
                        inactive: false,
                        facts: Default::default(),
                    }
                    .into()
                })
                .collect()
        }
    }

    let mut s = demo_snapshot();
    // Strip plans so built-in plan checks do not cover the top heavy query; heavy-query must remain visible!
    for q in s.workload.as_mut().unwrap().queries.iter_mut() {
        q.plan = None;
    }
    let baseline = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let heavy_ids: Vec<String> =
        baseline.findings.iter().filter(|f| f.check == "heavy-query").map(|f| f.id.to_string()).collect();
    assert!(!heavy_ids.is_empty(), "fixture without plans must emit heavy-query");

    let extra: Vec<Arc<dyn Check>> = vec![Arc::new(ObservationalQueryPolicy)];
    let with_plugin = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &extra, &roster, owner).unwrap()
    };
    let after_heavy_ids: Vec<String> =
        with_plugin.findings.iter().filter(|f| f.check == "heavy-query").map(|f| f.id.to_string()).collect();
    assert_eq!(
        after_heavy_ids, heavy_ids,
        "a plugin check carrying db_time_share must not suppress heavy-query unless facts.explains_elapsed_time is set"
    );
    let provenance = &with_plugin.provenance;
    let ext = provenance.extensions.iter().find(|e| e.id == "acme.query-tag-audit").expect("plugin extension");
    assert_eq!(ext.version.as_deref(), Some("2.4.1"), "plugin Check::version() must be retained");
}
