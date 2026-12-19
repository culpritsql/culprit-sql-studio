use super::{ENTRIES, EngineId, Registration, Registry, RosterBuildError, builtin};
use crate::engines::NativeEngineSpec;
use culprit_check_kit::engine_policy::EngineAnalysisPolicy;
use culprit_model::Roster;
use culprit_protocol::scan_sources::ScanSources;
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

struct Seventh;

impl NativeEngineSpec for Seventh {
    fn scan_sources(&self) -> &'static ScanSources<&'static [&'static str]> {
        super::super::UNREGISTERED_NATIVE_SPEC.scan_sources()
    }
    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        super::super::UNREGISTERED_NATIVE_SPEC.wait_rules()
    }
    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        super::super::UNREGISTERED_NATIVE_SPEC.waits()
    }
    fn claims_generic_section(&self, id: &str) -> bool {
        id == "test-section"
    }
}

#[test]
fn one_native_entry_supplies_selection_claims_and_analysis_without_granting_admission() {
    let mut extended = ENTRIES.to_vec();
    extended.push(Registration { spec: &Seventh, policy: &POLICY });
    let registry = Registry::new(&extended).unwrap();
    assert_eq!(registry.entries().last().unwrap().id(), &SEVENTH);
    assert!(registry.find(&SEVENTH).unwrap().spec.claims_generic_section("test-section"));
    let claimant = registry.claimant(|spec| spec.claims_generic_section("test-section")).ok().flatten().unwrap();
    assert_eq!(claimant.id(), &SEVENTH);
    let shipped = culprit_portable_roster::builtin_roster();
    assert!(shipped.require(&SEVENTH).is_err());
    assert!(builtin().find(&SEVENTH).is_none());
    let base = shipped.engines().next().unwrap().spec();
    let profile = Box::leak(Box::new(culprit_model::Profile { id: &SEVENTH, ..*base }));
    let request = Roster::new([&*profile], &[]).unwrap();
    let admitted = request.require(&SEVENTH).unwrap();
    assert_eq!(registry.policies.non_config_settings_for(admitted), ["test_setting"]);
    assert!(request.require(ENTRIES[0].id()).is_err());
}

#[test]
fn duplicate_ids_and_ambiguous_source_claims_are_distinct_from_absence() {
    let repeated = [ENTRIES[0], ENTRIES[0]];
    assert!(matches!(Registry::new(&repeated), Err(RosterBuildError::DuplicateId(id)) if &id == repeated[0].id()));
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
