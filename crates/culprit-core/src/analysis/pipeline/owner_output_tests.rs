use super::{Arc, Check, Finding, Pipeline, Refine, Report};
use crate::CheckEngines;
use crate::SnapshotDraft as Snapshot;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{
    CaptureIdentity,
    engine_access::{CheckPlans, EngineAccess},
};
use culprit_mssql_portable::reports::statements::{CachedStatementIdentity, StatementGrantReference};
use std::sync::atomic::{AtomicBool, Ordering};

struct FixedFinding(Finding);
impl Check for FixedFinding {
    fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo {
        engines.restrict(CheckInfo {
            id: culprit_model::CheckId::parse("fixture-check").expect("declared check ID"),
            title: String::new(),
            category: Category::Queries,
            engines: vec![culprit_portable_roster::engine_ids::SQLITE],
            requires: vec![],
            description: String::new(),
        })
    }

    fn run_in(&self, _: &Snapshot, _: EngineAccess, _: CheckPlans<'_>) -> Vec<Finding> {
        vec![self.0.clone()]
    }
}

struct InsertGrant(StatementGrantReference);
impl Refine for InsertGrant {
    fn name(&self) -> &str {
        "insert native grant"
    }

    fn refine_traced_in(
        &self,
        _: &Snapshot,
        findings: &mut Vec<Finding>,
        _: culprit_model::engine_access::EngineAccess,
        _: crate::CheckEngines<'_>,
    ) -> Vec<culprit_model::refinement::RefinementDecision> {
        findings[0].facts.statement_grant = Some(self.0.clone());
        Vec::new()
    }
}

struct Observe(Arc<AtomicBool>);
impl Refine for Observe {
    fn name(&self) -> &str {
        "observe callback output"
    }

    fn refine_traced_in(
        &self,
        _: &Snapshot,
        _: &mut Vec<Finding>,
        _: culprit_model::engine_access::EngineAccess,
        _: crate::CheckEngines<'_>,
    ) -> Vec<culprit_model::refinement::RefinementDecision> {
        self.0.store(true, Ordering::Relaxed);
        Vec::new()
    }
}

fn grant_reference() -> StatementGrantReference {
    StatementGrantReference {
        snapshot_key: "archived-grants".into(),
        observation_key: "statement-grant".into(),
        capture: CaptureIdentity { observation_id: "native-capture".into(), revision: None },
        identity: CachedStatementIdentity {
            plan_handle: "0102".into(),
            sql_handle: "0304".into(),
            statement_start_bytes: 0,
            statement_end_bytes: -1,
            created_without_offset: "2026-01-01T00:00:00".into(),
            plan_generation: "1".into(),
        },
    }
}

#[test]
fn excluded_check_and_refine_output_stop_before_the_next_consumer() {
    let report: Report = serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    let expected =
        serde_json::to_value(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err()).unwrap();
    let engines = CheckEngines::Admitted(&roster);

    let observed = Arc::new(AtomicBool::new(false));
    let admitted = Pipeline::builtin()
        .without_checks()
        .with_check_in(Arc::new(FixedFinding(report.findings[0].clone())), engines)
        .with_refine(Arc::new(Observe(observed.clone())))
        .run_admitted(report.snapshot.clone(), &roster, owner)
        .unwrap();
    assert!(observed.load(Ordering::Relaxed));
    let provenance = admitted.provenance.as_ref().unwrap();
    let mut labels: Vec<_> = culprit_checks::refine::BUILTIN_POLICIES.iter().map(|policy| policy.label()).collect();
    labels.push("observe callback output");
    assert_eq!(provenance.pipeline.refine, labels);

    for from_check in [true, false] {
        let observed = Arc::new(AtomicBool::new(false));
        let mut pipeline = Pipeline::builtin().without_checks();
        let mut finding = report.findings[0].clone();
        if from_check {
            finding.facts.statement_grant = Some(grant_reference());
        } else {
            pipeline = pipeline.with_refine(Arc::new(InsertGrant(grant_reference())));
        }
        let pipeline = pipeline
            .with_check_in(Arc::new(FixedFinding(finding)), engines)
            .with_refine(Arc::new(Observe(observed.clone())));
        let result = pipeline.run_admitted(report.snapshot.clone(), &roster, owner).unwrap_err();
        assert_eq!(serde_json::to_value(result).unwrap(), expected);
        assert!(!observed.load(Ordering::Relaxed));
    }
}

#[test]
fn admitted_replay_of_retained_input_matches_saved_serialization_with_all_engines() {
    let report: Report = serde_json::from_str(include_str!("../../../../../fixtures/pg-demo.report.json")).unwrap();
    let input = report.analysis_input();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&input.server.engine).unwrap();
    let pipeline = Pipeline::builtin();
    let mut admitted = pipeline.run_admitted(input.clone(), &roster, owner).unwrap();
    let revision = option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA"));
    let analyzer = &mut admitted.provenance.as_mut().expect("replay reports its provenance").analyzer;
    assert_eq!(analyzer.component, "culprit-checks");
    assert_eq!(analyzer.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(analyzer.revision.as_deref(), revision.filter(|value| !value.trim().is_empty()));
    // Summary now retains the checked workload assessment. Pin it in both projections.
    let assessment = admitted.summary.workload_assessment.as_ref().expect("assessed workload");
    assert_eq!(assessment.statements.len(), 19);
    assert!(assessment.per_day.is_none(), "a short observation cannot establish daily rates");
    analyzer.revision = None;
    // The catalog evidence for these checks survives storage and presentation.
    for (id, schema, table) in [
        ("filtered-scan:public.orders(customer_id)", "public", "orders"),
        ("hot-updates:archive.wide", "archive", "wide"),
        ("filtered-scan:public.order_items(product_id)", "public", "order_items"),
    ] {
        let finding = admitted.findings.iter().find(|f| f.id == id).expect("catalog finding");
        assert_eq!(
            finding.facts.catalog_refs,
            [culprit_model::finding::CatalogObjectRef::Table { schema: schema.to_owned(), table: table.to_owned() }]
        );
    }
    assert_eq!(
        culprit_model::plan::digest(&serde_json::to_vec(&admitted).unwrap()),
        "39ee1b7c9835e2e1ead0a01ec9bd3bdf8aca13014f225916971c8f56811e58b9"
    );
    // Pin presentation independently from the storage layout of the advice parts.
    let target = culprit_model::AdvicePresentation::granted_for(owner);
    let presented = culprit_model::present_json_string(&admitted, target).unwrap();
    assert_eq!(
        culprit_model::plan::digest(presented.as_bytes()),
        "278cf10f2d7656c79f73134f7e3ec5fa5e4fec0a6b6125621262d2f9fbc7d0db"
    );
}
