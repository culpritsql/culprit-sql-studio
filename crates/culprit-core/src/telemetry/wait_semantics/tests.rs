use crate::telemetry::WaitCounterBinding;
use culprit_model::TelemetryInterval;
use culprit_model::waits::{LogRateGovernanceReason, WaitClass, WaitMechanism};
use culprit_protocol::wait_semantics::{
    NativeWaitMeaning, QueryWaitSemantics, WaitCaptureCoverage, WaitCaptureState, WaitDisposition,
};
use culprit_protocol::{QueryHistoryDescription, wait_semantics::WaitCounterObservation};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn typed_classes_use_the_existing_unique_analytical_keys() {
    let mut keys = BTreeSet::new();
    for class in WaitClass::ALL {
        assert!(keys.insert(class.key()));
        assert_eq!(WaitClass::classify(class.category()), *class);
        assert_eq!(serde_json::to_value(class).unwrap(), serde_json::json!(class.key()));
    }
    assert_eq!(keys.len(), 15);
}

#[test]
fn enabled_capture_requires_a_dictionary_but_never_establishes_read_completeness() {
    let mut evidence = QueryWaitSemantics {
        capture: WaitCaptureState::Enabled,
        coverage: WaitCaptureCoverage::Unverified,
        categories: BTreeMap::new(),
    };
    assert!(!evidence.is_valid());
    for capture in [WaitCaptureState::Disabled, WaitCaptureState::Unavailable] {
        evidence.capture = capture;
        assert!(evidence.is_valid());
    }
    let mut source = QueryHistoryDescription {
        acquisition_owner: None,
        population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
        population_catalog: None,
        interval: TelemetryInterval {
            native_id: "interval".into(),
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        waits: None,
        dimensions: Default::default(),
        native_properties: Default::default(),
    };
    assert!(source.is_valid());
    evidence.capture = WaitCaptureState::Enabled;
    evidence.categories.insert(
        "lock".into(),
        NativeWaitMeaning { native_name: "Lock".into(), disposition: WaitDisposition::Analyze(WaitClass::Lock) },
    );
    source.waits = Some(evidence);
    assert!(source.is_valid());
    source.waits.as_mut().unwrap().categories.clear();
    assert!(!source.is_valid());
}

#[test]
fn native_log_governance_mechanisms_are_source_owned_and_every_class_has_a_distinct_shared_key() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut keys = std::collections::BTreeSet::new();
    for class in WaitClass::ALL {
        assert!(keys.insert(class.key()));
        assert_eq!(WaitClass::from_label(class.category()), Some(*class));
    }
    let names = [
        "RBIO_RG_STORAGE",
        "RBIO_RG_REPLICA",
        "RBIO_RG_LOCALDESTAGE",
        "RBIO_RG_DESTAGE",
        "RBIO_RG_GEOREPLICA",
        "RBIO_RG_STORAGE_CHECKPOINT",
        "RBIO_RG_MIGRATION_TARGET",
    ];
    for engine in roster.engines().map(|owner| owner.id()) {
        for (name, reason) in names.iter().zip(LogRateGovernanceReason::ALL) {
            let expected = (engine == culprit_portable_roster::engine_ids::MSSQL)
                .then_some(WaitMechanism::LogRateGovernance(*reason));
            assert_eq!(crate::engines::native_spec_for_id(&engine).waits().rules.mechanism(name), expected);
        }
        assert_eq!(
            crate::engines::native_spec_for_id(&engine).waits().rules.mechanism("RBIO_RG_FUTURE_COMPONENT"),
            None
        );
        assert_eq!(crate::engines::native_spec_for_id(&engine).waits().rules.mechanism("WRITELOG"), None);
    }
}

#[test]
fn a_wait_counter_cannot_claim_another_native_mechanism_or_engine() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut row = WaitCounterObservation {
        source: crate::source_id::WAITS.into(),
        wait_type: "RBIO_RG_STORAGE".into(),
        mechanism: crate::engines::native_spec_for_id(&culprit_portable_roster::engine_ids::MSSQL)
            .waits()
            .rules
            .mechanism("RBIO_RG_STORAGE"),
        scope: culprit_model::MeasurementScope::Database,
        reset: culprit_model::time::ResetMarker::Unknown,
        waiting_tasks_count: "9007199254740993".into(),
        wait_time_ms: "18446744073709551615".into(),
        signal_wait_time_ms: "0".into(),
        max_wait_time_ms: "0".into(),
    };
    assert!(row.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
    for engine in
        roster.engines().map(|owner| owner.id()).filter(|engine| *engine != culprit_portable_roster::engine_ids::MSSQL)
    {
        assert!(!row.is_valid_for(engine));
    }
    row.mechanism = None;
    assert!(!row.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
    row.mechanism = crate::engines::native_spec_for_id(&culprit_portable_roster::engine_ids::MSSQL)
        .waits()
        .rules
        .mechanism("RBIO_RG_REPLICA");
    assert!(!row.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
}

#[test]
fn client_result_output_has_one_native_mapping_and_keeps_the_shared_network_class() {
    let roster = culprit_portable_roster::builtin_roster();
    let mechanism = WaitMechanism::ClientResultOutput;
    assert_eq!(mechanism.class(), WaitClass::Network);
    assert_eq!(serde_json::to_value(mechanism).unwrap(), serde_json::json!({"kind":"client-result-output"}));
    for engine in roster.engines().map(|owner| owner.id()) {
        let expected = (engine == culprit_portable_roster::engine_ids::MSSQL).then_some(mechanism);
        assert_eq!(
            crate::engines::native_spec_for_id(&engine).waits().rules.mechanism("ASYNC_NETWORK_IO"),
            expected,
            "{engine:?}"
        );
        for unknown in ["async_network_io", "ASYNC_NETWORK_IO_FUTURE", "NET_WAIT", "RESOURCE_SEMAPHORE"] {
            assert_eq!(
                crate::engines::native_spec_for_id(&engine).waits().rules.mechanism(unknown),
                None,
                "{engine:?}: {unknown}"
            );
        }
    }
}

#[test]
fn a_historical_output_wait_counter_keeps_exact_native_counts_without_current_participant_authority() {
    let mut row = WaitCounterObservation {
        source: crate::source_id::WAITS.into(),
        wait_type: "ASYNC_NETWORK_IO".into(),
        mechanism: Some(WaitMechanism::ClientResultOutput),
        scope: culprit_model::MeasurementScope::Server,
        reset: culprit_model::time::ResetMarker::Unknown,
        waiting_tasks_count: "9007199254740993".into(),
        wait_time_ms: "18446744073709551615".into(),
        signal_wait_time_ms: "0".into(),
        max_wait_time_ms: "0".into(),
    };
    assert!(row.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
    let restored: WaitCounterObservation = serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap();
    assert_eq!(restored, row);
    assert_eq!(restored.waiting_tasks_count, "9007199254740993");
    assert_eq!(restored.wait_time_ms, "18446744073709551615");
    assert_eq!(restored.reset, culprit_model::time::ResetMarker::Unknown);
    row.mechanism = None;
    assert!(!row.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
    row.mechanism = Some(WaitMechanism::LogRateGovernance(LogRateGovernanceReason::ReplicaLogApply));
    assert!(!row.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
}

#[test]
fn wait_counter_observation_rejects_malformed_counts_and_invalid_reset_markers() {
    let valid_wire = WaitCounterObservation {
        mechanism: None,
        source: crate::source_id::WAITS.into(),
        wait_type: "WRITELOG".into(),
        scope: culprit_model::MeasurementScope::Database,
        reset: culprit_model::time::ResetMarker::Unknown,
        waiting_tasks_count: "0".into(),
        wait_time_ms: "1".into(),
        signal_wait_time_ms: "0".into(),
        max_wait_time_ms: "1".into(),
    };
    assert!(valid_wire.is_valid());
    for bad in ["-1", "1.5", "18446744073709551616", "", "NaN"] {
        let mut invalid = valid_wire.clone();
        invalid.wait_time_ms = bad.into();
        assert!(!invalid.is_valid(), "{bad}");
    }
    let mut invalid_reset = valid_wire;
    invalid_reset.reset = culprit_model::time::ResetMarker::At("unknown-time".into());
    assert!(!invalid_reset.is_valid());
}
