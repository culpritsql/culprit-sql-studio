use crate::telemetry::*;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{DatabaseIdentity, MeasurementScope, format, t};
use culprit_model::{
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::{NativeReadContext, SourcePartition};

fn gateway(pool: &str, waiting: u64) -> crate::Observation {
    let object = "sys.dm_exec_query_optimizer_memory_gateways";
    crate::Observation::from_counters(
        culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id,
        NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new("Big Gateway")
                .qualified("native_object", object)
                .qualified("resource_pool_id", pool),
            scope: MeasurementScope::Server,
            counters: [
                ("maximum-compilers", "max_count", 1),
                ("active-compilers", "active_count", 1),
                ("waiting-compilers", "waiter_count", waiting),
            ]
            .into_iter()
            .map(|(key, name, value)| {
                NativeCounterSample::gauge(key, value, CounterUnit::Count, MeasurementScope::Server, object, name)
            })
            .collect(),
            properties: [
                ("threshold".into(), "-1".into()),
                ("threshold_factor".into(), "8".into()),
                ("is_active".into(), "0".into()),
            ]
            .into(),
        },
    )
    .unwrap()
}

fn snapshot() -> CompilerAdmissionSnapshot {
    CompilerAdmissionSnapshot {
        source: culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
        context: None,
        observations: vec![gateway("2", 9_007_199_254_740_993), gateway("3", 0)],
    }
}

fn waiter() -> crate::Observation {
    let request: ActivityObservation = serde_json::from_value(serde_json::json!({
        "key":{"session":{"id":"51","generation":"session-generation"},"request":{"id":"0","generation":"request-generation"},"transaction":null},
        "idle":false,"scope":"request-database","state":"suspended","database":"app","command":"SELECT","last_request_age_ms":null,
        "open_transactions":0,"elapsed_ms":"1000","transaction_age_ms":null,"session_counters":{},"request_counters":{},
        "blocking_status":"unknown","waiting_on_lock":null,
        "wait":{"class":"compilation-admission","identified_resources":[],"resources":null,"native_type":"source-issued-compiler-wait","elapsed_ms":"1000","owners":[]},
        "query_hash":null,"statement_identity":{"id":"native-statement","qualifiers":{}},"client":null,
        "statement":{"state":"unavailable","reason":"not-collected"}
    })).unwrap();
    let waiter = CompilerWaiterObservation { observed_at: "2020-01-01T00:00:00Z".into(), request };
    crate::Observation::sample(
        culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id,
        waiter.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CompilerWaiter(
            Box::new(waiter),
        ))),
    )
}

#[test]
fn raw_shared_counts_remain_exact_independent_gate_context_without_a_memory_total_or_owner_claim() {
    let raw = snapshot();
    let report = raw.explain(None).unwrap();
    assert_eq!(report.gateways.len(), 2);
    assert!(report.waiters.is_empty());
    assert_eq!(report.gateways[0].observation_key, raw.observations[0].key);
    assert!(report.gateways[0].explanation.contains(&format::digits("9007199254740993".into())));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.compiler_admission.limit.context")));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.compiler_admission.limit.ownership")));
    let json = serde_json::to_value(&report).unwrap();
    for absent in ["memory_total", "workload", "fix_sql", "snapshot", "observations"] {
        assert!(json.get(absent).is_none());
    }
}

#[test]
fn an_exact_affected_request_is_retained_with_partial_source_coverage_and_never_assigned_a_pool() {
    let mut raw = snapshot();
    raw.context = Some(NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "app",
            "synthetic.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal { member: None, epoch: None },
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        database_writable: None,
    });
    raw.observations.insert(0, waiter());
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(&raw.source).unwrap(),
        state: SourceState::Partial,
        reason: Some(culprit_model::LocalizedText::engine("synthetic partial native read")),
    };
    let report = raw.explain(Some(&source)).unwrap();
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.waiters.len(), 1);
    assert_eq!(report.waiters[0].observation_key, raw.observations[0].key);
    assert_eq!(report.waiters[0].activity.session.generation, "session-generation");
    assert!(report.waiters[0].investigation.contains(&t!("view.compiler_admission.waiter.investigate")));
    let json = serde_json::to_value(&report.waiters[0]).unwrap();
    for absent in ["pool", "gateway", "memory", "query", "cost", "share", "fix_sql"] {
        assert!(json.get(absent).is_none());
    }
}

#[test]
fn a_compiler_report_cannot_borrow_a_foreign_clock_or_an_unrelated_empty_source() {
    let mut raw = snapshot();
    let context = NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "app",
            "synthetic.invalid",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        database_writable: None,
    };
    assert!(context.is_valid());
    raw.context = Some(context);
    assert!(raw.explain(None).is_err());
    raw.context = None;
    raw.observations.clear();
    let mut coverage = SourceOutcome {
        source: culprit_model::SourceId::parse(&raw.source).unwrap(),
        state: SourceState::Empty,
        reason: None,
    };
    assert!(raw.explain(Some(&coverage)).is_ok());
    coverage.source = culprit_model::SourceId::parse(culprit_mssql::read_sources::activity::TASK_SPACE.id).unwrap();
    assert!(raw.explain(Some(&coverage)).is_err());
}

#[test]
fn invalid_schema_or_source_outcomes_withhold_the_explanation_but_not_the_original_facts() {
    let original = snapshot();
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::NotApplicable] {
        let source =
            SourceOutcome { source: culprit_model::SourceId::parse(&original.source).unwrap(), state, reason: None };
        assert!(original.explain(Some(&source)).is_err());
    }
    let mut invalid = original.clone();
    invalid.observations.push(invalid.observations[0].clone());
    assert!(invalid.explain(None).is_err());
    assert_eq!(original.observations.len(), 2);
    assert!(original.context.is_none());
}
