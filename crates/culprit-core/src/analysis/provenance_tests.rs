use std::sync::Arc;

use crate::{Check, Finding, Report, SnapshotDraft as Snapshot};
use culprit_model::analysis_provenance::{AnalysisOrigin, AnalysisStage};
use culprit_model::finding::CheckInfo;

use crate::analysis::pipeline::{Pipeline, Prepare, Refine};

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap()
}

struct CatalogRemoved;
impl Prepare for CatalogRemoved {
    fn name(&self) -> &str {
        "test catalog removed"
    }
    fn version(&self) -> Option<&str> {
        Some("2")
    }
    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        _: crate::analysis::PrepareContext<'_>,
    ) -> culprit_model::error::Result<()> {
        snapshot.tables.clear();
        Ok(())
    }
}

struct NoChange;
impl Refine for NoChange {
    fn name(&self) -> &str {
        "test no change"
    }
    fn refine_traced_in(
        &self,
        _: &Snapshot,
        _: &mut Vec<Finding>,
        _: culprit_model::engine_access::EngineAccess,
        _: culprit_model::CheckEngines<'_>,
    ) -> Vec<culprit_model::refinement::RefinementDecision> {
        Vec::new()
    }
}

struct Extra {
    id: String,
    version: Option<&'static str>,
}
impl Check for Extra {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        let mut info = crate::analysis::all()[0].info_in(engines);
        info.id = culprit_model::CheckId::parse(&self.id).unwrap();
        info
    }
    fn version(&self) -> Option<&str> {
        self.version
    }
    fn run_in(
        &self,
        _snapshot: &Snapshot,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        Vec::new()
    }
}

#[test]
fn original_input_survives_preparation_and_serialization() {
    let original = snapshot();
    assert!(!original.tables.is_empty());
    let expected = serde_json::to_value(&original).unwrap();
    let report = {
        let snapshot = original;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        Pipeline::builtin().with_prepare(Arc::new(CatalogRemoved)).run_admitted(snapshot, &roster, owner).unwrap()
    };
    assert!(report.snapshot.tables.is_empty());
    assert_eq!(serde_json::to_value(report.analysis_input()).unwrap(), expected);
    let evidence = report.evidence.as_ref().unwrap();
    assert!(evidence.collected.is_none(), "a supplied snapshot does not identify pristine provider collection");
    let provenance = &report.provenance;
    assert_eq!(provenance.origin, AnalysisOrigin::Snapshot);
    assert_eq!(provenance.analyzer.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    assert!(provenance.collection.is_none());
    let reread: Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(reread.analysis_input()).unwrap(), expected);
    assert!(reread.snapshot.tables.is_empty());
}

#[test]
fn only_registered_extensions_keep_their_own_versions_and_order() {
    let snapshot = snapshot();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let builtin = crate::analysis::all()[0].info_in(engines).id;
    let report = Pipeline::builtin()
        .with_check_in(Arc::new(Extra { id: "example-provenance".into(), version: Some("1.2") }), engines)
        .with_check_in(Arc::new(Extra { id: "example-provenance".into(), version: Some("99") }), engines)
        .with_check_in(Arc::new(Extra { id: builtin.to_string(), version: Some("99") }), engines)
        .with_prepare(Arc::new(CatalogRemoved))
        .with_refine(Arc::new(NoChange))
        .run_admitted(snapshot, &roster, owner)
        .unwrap();
    let p = &report.provenance;
    assert_eq!(p.extensions.len(), 3);
    assert_eq!(p.extensions[0].stage, AnalysisStage::Check);
    assert_eq!(p.extensions[0].version.as_deref(), Some("1.2"));
    assert_eq!(p.extensions[1].stage, AnalysisStage::Prepare);
    assert_eq!(p.extensions[1].version.as_deref(), Some("2"));
    assert_eq!(p.extensions[2].stage, AnalysisStage::Refine);
    assert_eq!(p.extensions[2].version, None);
    assert_eq!(p.pipeline.checks.last().map(String::as_str), Some("example-provenance"));
    assert_eq!(p.pipeline.prepare.last().map(String::as_str), Some("test catalog removed"));
    assert_eq!(p.pipeline.refine.last().map(String::as_str), Some("test no change"));
    assert!(report.refinement.iter().all(|decision| decision.rule != NoChange.name()));
}

#[test]
fn a_prepared_report_requires_provenance_and_preserves_unknown_build_details() {
    let mut report: Report = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    report.evidence = None;
    let analyzer = culprit_model::ComponentVersion::unknown("prepared-report-fixture");
    report.provenance.analyzer = analyzer.clone();
    let mut wire = serde_json::to_value(report).unwrap();
    assert!(wire.get("evidence").is_none());
    let saved: Report = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(saved.provenance.analyzer, analyzer);
    assert!(std::ptr::eq(saved.analysis_input(), &saved.snapshot));

    wire["provenance"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<Report>(wire.clone()).is_err());
    wire.as_object_mut().unwrap().remove("provenance");
    assert!(serde_json::from_value::<Report>(wire).is_err());
}

#[test]
fn a_report_requires_one_assessment_per_workload_query() {
    let report: Report = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let mut wire = serde_json::to_value(report).unwrap();
    let statements = &mut wire["summary"]["workload_assessment"]["statements"];
    statements.as_array_mut().unwrap().pop().unwrap();
    assert!(serde_json::from_value::<Report>(wire.clone()).is_err());

    wire["summary"].as_object_mut().unwrap().remove("workload_assessment");
    assert!(serde_json::from_value::<Report>(wire.clone()).is_err());

    wire["snapshot"]["workload"] = serde_json::Value::Null;
    let without_history: Report = serde_json::from_value(wire).unwrap();
    assert!(without_history.summary.workload_assessment.is_none());
}

#[test]
fn pure_analysis_is_deterministic_and_shared_evidence_is_redacted() {
    let original = snapshot();
    let first = {
        let snapshot = original.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let second = {
        let snapshot = original.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(serde_json::to_value(first).unwrap(), serde_json::to_value(second).unwrap());
    let mut planted = original;
    planted.workload.as_mut().unwrap().queries[0].text = "SELECT 'PROVENANCE_PRIVATE_VALUE'".into();
    let shared = {
        let snapshot = {
            let snapshot: &crate::SnapshotDraft = &planted;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            crate::redact::redact_snapshot_in(&crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap()).unwrap()
        };
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(!serde_json::to_string(&shared).unwrap().contains("PROVENANCE_PRIVATE_VALUE"));
    assert!(planted.queries()[0].text.contains("PROVENANCE_PRIVATE_VALUE"));
}

#[test]
fn report_evidence_deduplicates_collected_snapshot_when_identical_to_input() {
    let original = snapshot();
    let mut report = {
        let snapshot = original.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    report.evidence.as_mut().unwrap().collected = Some(Box::new(original.clone()));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["evidence"]["collected"], serde_json::Value::String("same-as-input".into()));
    let roundtrip: Report = serde_json::from_value(json).unwrap();
    assert_eq!(
        serde_json::to_value(roundtrip.evidence.as_ref().unwrap().collected.as_ref().unwrap()).unwrap(),
        serde_json::to_value(&original).unwrap()
    );
}

#[derive(Default)]
struct ObservedDescription {
    descriptions: std::sync::atomic::AtomicUsize,
    runs: std::sync::atomic::AtomicUsize,
    replacement: Option<&'static str>,
}

impl Check for ObservedDescription {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        let count = self.descriptions.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id = if count == 0 { None } else { self.replacement }.unwrap_or("observed-description");
        CheckInfo {
            id: culprit_model::CheckId::parse(id).unwrap(),
            title: format!("observation-{count}"),
            category: culprit_model::finding::Category::Queries,
            description: String::new(),
            engines: engines.ids(),
            requires: vec![],
        }
    }

    fn run_in(
        &self,
        _: &Snapshot,
        _: culprit_model::engine_access::EngineAccess,
        _: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        self.runs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Vec::new()
    }
}

#[test]
fn one_description_per_run_drives_both_assessment_and_provenance() {
    use std::sync::atomic::Ordering::Relaxed;
    let input = snapshot();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&input.server.engine)).unwrap();
    let owner = roster.require(&input.server.engine).unwrap();
    let observed = Arc::new(ObservedDescription::default());
    let pipeline = Pipeline::builtin()
        .without_checks()
        .with_check_in(observed.clone(), culprit_model::CheckEngines::Admitted(&roster));
    assert_eq!(observed.descriptions.load(Relaxed), 1);
    for pass in 1..=2 {
        let report = pipeline.run_admitted(input.clone(), &roster, owner).unwrap();
        assert_eq!(observed.descriptions.load(Relaxed), pass + 1);
        assert_eq!(observed.runs.load(Relaxed), pass);
        let provenance = report.provenance;
        assert_eq!(provenance.pipeline.checks, ["observed-description"]);
        assert_eq!(report.assessments.len(), 1);
        assert_eq!(report.assessments[0].title, format!("observation-{pass}"));
        assert_eq!(report.assessments[0].check.as_str(), provenance.pipeline.checks[0]);
    }
}

#[test]
fn a_changed_extension_identity_is_rejected_before_it_can_run() {
    use std::sync::atomic::Ordering::Relaxed;
    let input = snapshot();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&input.server.engine)).unwrap();
    let owner = roster.require(&input.server.engine).unwrap();
    let replaced = Arc::new(ObservedDescription { replacement: Some("config"), ..Default::default() });
    let pipeline = Pipeline::builtin().with_check_in(replaced.clone(), culprit_model::CheckEngines::Admitted(&roster));
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    assert!(pipeline.checks().last().unwrap().run_in(&input, access, plans).is_err());
    assert!(pipeline.run_admitted(input, &roster, owner).is_err());
    assert_eq!(replaced.runs.load(Relaxed), 0);
}

#[test]
fn wrong_snapshot_owner_is_refused_before_any_plugin_callback() {
    struct NeverCalled;
    impl Check for NeverCalled {
        fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
            culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
        }

        fn info_in(&self, _: culprit_model::CheckEngines<'_>) -> CheckInfo {
            panic!("ownership must be checked before metadata");
        }

        fn run_in(
            &self,
            _: &Snapshot,
            _: culprit_model::engine_access::EngineAccess,
            _: culprit_model::engine_access::CheckPlans<'_>,
        ) -> Vec<Finding> {
            panic!("wrong-owner analysis cannot execute a check");
        }

        fn evidence_in(
            &self,
            _: &Snapshot,
            _: culprit_model::engine_access::EngineAccess,
        ) -> culprit_model::check_evidence::CheckEvidence {
            panic!("wrong-owner analysis cannot inspect evidence");
        }

        fn version(&self) -> Option<&str> {
            panic!("wrong-owner analysis cannot inspect the plugin version");
        }
    }

    let snapshot = snapshot();
    let roster = culprit_portable_roster::builtin_roster();
    let foreign_id = if snapshot.server.engine == culprit_portable_roster::engine_ids::SQLITE {
        culprit_portable_roster::engine_ids::POSTGRES
    } else {
        culprit_portable_roster::engine_ids::SQLITE
    };
    let engine = roster.resolve(&foreign_id).unwrap();
    let expected = crate::ResolvedSnapshot::open(&snapshot, &roster, engine).err().unwrap();
    let error = crate::analysis::analyze_admitted(snapshot, &[Arc::new(NeverCalled)], &roster, engine).unwrap_err();
    assert_eq!((error.code, error.message), (expected.code, expected.message));
}

#[test]
fn plans_inserted_by_preparation_are_admitted_before_check_callbacks() {
    use culprit_model::CheckEngines;
    use culprit_model::{
        check_evidence::CheckEvidence,
        engine_access::{CheckPlans, EngineAccess},
    };
    use culprit_portable_roster::BuiltinPlan as Plan;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

    struct InsertPlan {
        plan: Plan,
        retained: bool,
    }
    impl Prepare for InsertPlan {
        fn name(&self) -> &str {
            "insert nested plan"
        }

        fn prepare_in_roster(
            &self,
            snapshot: &mut Snapshot,
            _: crate::analysis::PrepareContext<'_>,
        ) -> culprit_model::error::Result<()> {
            let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
            if self.retained {
                query.plan_history = Some(crate::PlanHistory {
                    source: culprit_model::LocalizedText::engine("saved plan"),
                    kind: culprit_model::workload::PlanHistoryKind::Workload,
                    note: culprit_model::LocalizedText::engine("retained plan"),
                    captured_plan_id: None,
                    captured_plan: Some(self.plan.clone()),
                });
            } else {
                query.plan = Some(self.plan.clone());
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct CheckWitness {
        refuse_callbacks: AtomicBool,
        runs: AtomicUsize,
    }

    impl CheckWitness {
        fn callback(&self) {
            assert!(!self.refuse_callbacks.load(Relaxed), "nested plan must be admitted before check callbacks");
        }
    }

    impl Check for CheckWitness {
        fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
            culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
        }

        fn info_in(&self, _: CheckEngines<'_>) -> CheckInfo {
            self.callback();
            CheckInfo {
                id: culprit_model::CheckId::parse("nested-plan-witness").expect("declared check ID"),
                title: "Nested plan witness".into(),
                category: culprit_model::finding::Category::Queries,
                engines: vec![culprit_portable_roster::engine_ids::MSSQL],
                requires: vec![],
                description: "Checks the prepared plan policy".into(),
            }
        }

        fn version(&self) -> Option<&str> {
            self.callback();
            None
        }

        fn evidence_in(&self, _: &Snapshot, _: EngineAccess) -> CheckEvidence {
            self.callback();
            CheckEvidence::Available
        }

        fn run_in(&self, snapshot: &Snapshot, _: EngineAccess, plans: CheckPlans<'_>) -> Vec<Finding> {
            self.callback();
            let query = &snapshot.queries()[0];
            let plan = query.plan.as_ref().or_else(|| query.plan_history.as_ref()?.captured_plan.as_ref()).unwrap();
            assert_eq!(plans.plan_view(plan).unwrap().unwrap().id(), culprit_portable_roster::engine_ids::POSTGRES);
            self.runs.fetch_add(1, Relaxed);
            Vec::new()
        }
    }

    let postgres: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let plan = postgres.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    let mut snapshot = snapshot();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.truncate(1);
    queries[0].plan = None;
    queries[0].plan_history = None;

    let restricted = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let shared = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
    ])
    .unwrap();
    for retained in [false, true] {
        let prepare = Arc::new(InsertPlan { plan: plan.clone(), retained });
        let witness = Arc::new(CheckWitness::default());
        let pipeline =
            Pipeline::builtin().with_prepare(prepare).with_check_in(witness.clone(), CheckEngines::Admitted(&shared));

        witness.refuse_callbacks.store(true, Relaxed);
        let engine = restricted.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let expected = restricted.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap_err();
        let error = pipeline.run_admitted(snapshot.clone(), &restricted, engine).unwrap_err();
        assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
        assert_eq!(witness.runs.load(Relaxed), 0);

        witness.refuse_callbacks.store(false, Relaxed);
        let engine = shared.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        pipeline.run_admitted(snapshot.clone(), &shared, engine).unwrap();
        assert_eq!(witness.runs.load(Relaxed), 1);
    }
}
