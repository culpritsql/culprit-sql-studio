use super::{Arc, Check, Finding, Pipeline, Refine, Report};
use crate::SnapshotDraft as Snapshot;
use culprit_model::CheckEngines;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{
    CaptureIdentity,
    engine_access::{CheckPlans, EngineAccess},
};
use culprit_mssql_portable::reports::statements::{CachedStatementIdentity, StatementGrantReference};
use std::sync::atomic::{AtomicBool, Ordering};

struct FixedFinding(Finding);

culprit_check_kit::check_list! {
    enum FixtureCheck {
        Fixture = "fixture-check",
    }
}

fn fixture_id() -> culprit_model::CheckId {
    culprit_check_kit::ListedCheck::id(FixtureCheck::Fixture)
}

impl Check for FixedFinding {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo {
        engines.restrict(CheckInfo {
            id: fixture_id(),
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
        _: culprit_model::CheckEngines<'_>,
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
        _: culprit_model::CheckEngines<'_>,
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
            twin: 0,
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
fn an_extension_cannot_claim_another_checks_assessment_live_or_standalone() {
    let report: Report = serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let owner = roster.require(&report.snapshot.server.engine).unwrap();
    let engines = CheckEngines::Admitted(&roster);
    let observed = Arc::new(AtomicBool::new(false));
    let finding = report.findings[0].clone();
    assert_ne!(finding.check, fixture_id());
    let pipeline = Pipeline::builtin()
        .without_checks()
        .with_check_in(Arc::new(FixedFinding(finding)), engines)
        .with_refine(Arc::new(Observe(observed.clone())));
    let standalone = pipeline.checks()[0].run_in(&report.snapshot, EngineAccess::admitted(owner), engines.plans());
    let live = pipeline.run_admitted(report.snapshot, &roster, owner);
    let expected = culprit_model::Error::from(culprit_model::EngineRefusal::InvalidSource);
    assert_eq!(standalone.unwrap_err().message, expected.message);
    assert_eq!(live.unwrap_err().message, expected.message);
    assert!(!observed.load(Ordering::Relaxed));
}

#[test]
fn portable_check_output_requires_its_declaration_even_when_the_last_row_is_wrong() {
    use culprit_check_kit::{CheckDecl, CheckText, Contributions, Scan};
    struct Portable {
        declaration: CheckDecl,
        findings: Vec<culprit_check_kit::Finding>,
    }

    impl culprit_check_kit::Check for Portable {
        fn declaration(&self) -> &CheckDecl {
            &self.declaration
        }

        fn run(&self, _: &Scan<'_>) -> culprit_model::Result<culprit_check_kit::Findings> {
            Ok(self.findings.clone().into())
        }
    }

    let report: Report = serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let source = crate::ResolvedSnapshot::resolve(&report.snapshot, &roster).unwrap();
    let input = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let supplied = Contributions::default();
    let scan = input.scan(&supplied).unwrap();
    let original = report.findings[0].clone().base.map_facts(|facts| facts.base);
    assert_ne!(original.check, fixture_id());
    let mut admitted = original.clone();
    admitted.check = fixture_id();
    // A finding family may deliberately differ from the owning check. Its family never proves check ownership.
    let mut plugin = Portable {
        declaration: CheckDecl::new(
            FixtureCheck::Fixture,
            Category::Queries,
            culprit_check_kit::who::MEASURED_STATEMENT,
            &[culprit_check_kit::evidence::requirements::Requirement::Unknown],
            || CheckText { title: "Test".into(), description: "Test".into() },
        ),
        findings: vec![admitted.clone()],
    };
    assert_eq!(culprit_checks::analyze(&scan, &roster, &[&plugin]).unwrap(), vec![admitted].into());
    plugin.findings.push(original);
    let standalone = culprit_checks::analyze(&scan, &roster, &[&plugin]);
    let replay = crate::analysis::analyze_portable_snapshot(source, Contributions::default(), &[&plugin]);
    let expected = culprit_model::Error::from(culprit_model::EngineRefusal::InvalidSource);
    assert_eq!(standalone.unwrap_err().message, expected.message);
    assert_eq!(replay.unwrap_err().message, expected.message);
}

#[test]
fn excluded_check_and_refine_output_stop_before_the_next_consumer() {
    let mut report: Report =
        serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    report.findings[0].base.check = fixture_id();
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
    let provenance = &admitted.provenance;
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
    let analyzer = &mut admitted.provenance.analyzer;
    assert_eq!(analyzer.component, "culprit-checks");
    assert_eq!(analyzer.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(analyzer.revision.as_deref(), revision.filter(|value| !value.trim().is_empty()));
    // Summary now retains the checked workload assessment. Pin it in both projections.
    let assessment = admitted.summary.workload_assessment.as_ref().expect("assessed workload");
    assert_eq!(assessment.statements.len(), 19);
    assert!(assessment.per_day.is_none(), "a short observation cannot establish daily rates");
    // Both build fields are checked above. Keep the content digests stable across releases.
    analyzer.version = Some("test-version".into());
    analyzer.revision = None;
    // The old joined display key could not distinguish periods inside identifiers.
    // These five accesses must retain catalog spelling, query order and operators on replay.
    assert_eq!(admitted.summary.index_usage.len(), 5);
    assert_eq!(admitted.summary.index_usage, report.summary.index_usage);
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
    // Pin presentation independently from the storage layout of the advice parts.
    let target = culprit_model::AdvicePresentation::granted_for(owner);
    let presented = culprit_model::present_json_string(&admitted, target).unwrap();
    let digests =
        [serde_json::to_vec(&admitted).unwrap(), presented.into_bytes()].map(|text| culprit_model::plan::digest(&text));
    assert_eq!(
        digests,
        [
            "29361637781881a22939f1fb045708cec3398a40b31254d7e93f29b9e30d49b6",
            "b6deb92011cb5a827ffa06c33e7c7af664186b83a4bd3fbb90cf36ea514fa9f9",
        ]
    );
}
