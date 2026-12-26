use super::{
    EngineId, Implementation, NativeEngineSpec, OwnEngine, Registration, Registry, RosterBuildError, SPECS, builtin,
};
use culprit_check_kit::engine_policy::EngineAnalysisPolicy;
use culprit_check_kit::own_policies::OwnPolicies;
use culprit_knowledge_roster::ENGINES;
use culprit_model::Roster;
use std::collections::BTreeSet;

// Adding a shipped portable engine requires an explicit native or portable-only decision.
const PORTABLE_ONLY: &[EngineId] = &[];

#[test]
fn every_shipped_profile_has_one_classification() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut classified: BTreeSet<_> = builtin().entries().map(|entry| entry.id().clone()).collect();
    for id in PORTABLE_ONLY {
        assert!(classified.insert(id.clone()), "{id} is also native");
    }
    assert_eq!(classified, roster.engines().map(|engine| engine.id()).collect());
}

static SEVENTH: EngineId = EngineId::from_static("test-seventh");
static POLICY: EngineAnalysisPolicy =
    EngineAnalysisPolicy { non_config_settings: &["test_setting"], ..EngineAnalysisPolicy::default_for(&SEVENTH) };

/// It answers like SQLite, except about its own source.
static OWN: OwnEngine = OwnEngine {
    analysis: &POLICY,
    policies: OwnPolicies {
        statement_error: Some(|_, error| (error == "test-error").then(|| "seventh".into())),
        ..culprit_sqlite_knowledge::own_policies::ENGINE.policies
    },
};

struct Seventh;

impl NativeEngineSpec for Seventh {
    crate::engines::provide_policies! { requests: NativeRequests }

    crate::engines::decline_policies! {
        cached_plans: NativeCachedPlans,
        catalog: NativeCatalogPolicy,
        checks: NativeChecks,
        cleanup: NativeCleanup,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        evidence: NativeCheckEvidence,
        history: NativeHistory,
        incidents: NativeIncidentReports,
        operational: NativeOperationalReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        retained_settings: NativeRetainedSettings,
        samples: NativeSamples,
        scan: NativeScan,
        sections: NativeSections,
        session_census: NativeCensus,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
        statements: NativeStatementCounters,
    }

    fn retained_catalog(&self) -> Box<dyn crate::retained_synthesis::collected_evidence::catalogs::CatalogProjection> {
        Box::new(crate::retained_synthesis::collected_evidence::catalogs::SettingsOnly)
    }

    fn settings(&self) -> Option<&dyn crate::NativeSettings> {
        None
    }
}

impl crate::NativeRequests for Seventh {
    fn reports_sql_agent_step(&self) -> bool {
        true
    }
}

#[test]
fn one_native_entry_supplies_selection_claims_and_analysis_without_granting_admission() {
    let extended = || ENGINES.iter().copied().chain([&OWN]);
    let specs = [SPECS, &[Implementation { engine: &SEVENTH, spec: &Seventh }]].concat();
    let registry = Registry::new(extended(), &specs).unwrap();
    assert_eq!(registry.entries().last().unwrap().id(), &SEVENTH);
    assert!(registry.select(&SEVENTH, |spec| spec.requests().reports_sql_agent_step()));
    let label =
        |entry: &Registration| entry.own.policies.statement_error?(&culprit_sqlite_portable::PROFILE, "test-error");
    let claimant = registry.claimant(|entry| label(entry).as_deref() == Some("seventh")).ok().flatten().unwrap();
    assert_eq!(claimant.id(), &SEVENTH);
    let policies_alone = Registry::new(extended(), SPECS).unwrap();
    assert!(!policies_alone.select(&SEVENTH, |spec| spec.requests().reports_sql_agent_step()));
    let shipped = culprit_portable_roster::builtin_roster();
    assert!(shipped.require(&SEVENTH).is_err());
    assert!(builtin().find(&SEVENTH).is_none());
    let base = shipped.engines().next().unwrap().spec();
    let profile = Box::leak(Box::new(culprit_model::Profile { id: &SEVENTH, ..*base }));
    let request = Roster::new([&*profile], &[]).unwrap();
    let admitted = request.require(&SEVENTH).unwrap();
    assert_eq!(registry.policies.non_config_settings_for(admitted), ["test_setting"]);
    assert!(request.require(ENGINES[0].id()).is_err());
}

#[test]
fn duplicate_ids_and_ambiguous_source_claims_are_distinct_from_absence() {
    let repeated = Registry::new([ENGINES[0], ENGINES[0]].into_iter(), SPECS);
    assert!(matches!(repeated, Err(RosterBuildError::DuplicateId(id)) if &id == ENGINES[0].id()));
    assert!(matches!(builtin().claimant(|_| false), Ok(None)));
    assert!(builtin().claimant(|_| true).is_err());
}

#[test]
fn a_mixed_counter_set_is_invalid_during_owner_collection_even_before_sample_validation() {
    use culprit_model::{
        MeasurementScope, OwnerVisitor, OwnerWalkError,
        identity::NativeIdentity,
        native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    };

    let scope = MeasurementScope::Server;
    let counters = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new("sample"),
        scope,
        counters: vec![NativeCounterSample::gauge(
            "active",
            1,
            CounterUnit::Count,
            scope,
            "sys.dm_os_schedulers",
            "active",
        )],
        properties: Default::default(),
    };
    let mut observation = crate::Observation::sample(
        "independent",
        counters.key().unwrap(),
        crate::ObservationBody::CounterSet(Box::new(counters)),
    );
    let owners = OwnerVisitor::collect(&observation).unwrap();
    assert_eq!(owners.owners(), &[culprit_portable_roster::engine_ids::MSSQL]);
    observation.source = culprit_mysql_knowledge::thread_pool::MARIADB_THREAD_POOL_GROUPS.into();
    assert!(matches!(OwnerVisitor::collect(&observation), Err(OwnerWalkError::InvalidContext)));
    assert!(!observation.is_valid_sample());
}
