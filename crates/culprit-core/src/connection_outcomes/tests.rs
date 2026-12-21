use super::{BTreeMap, ConnectionOutcomeSnapshot, MeasurementScope, ResetMarker};
use culprit_model::{coverage::SourceState, identity::DatabaseIdentity};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    resources::{ConnectionOutcomeMetricKind, ConnectionOutcomeObservation},
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, ObservationReadContext, SourcePartition};

fn snapshot() -> ConnectionOutcomeSnapshot {
    let counters = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new("pg_stat_database")
            .qualified("dbid", "42")
            .qualified("postmaster_started_at", "2020-01-01T23:00:00Z"),
        scope: MeasurementScope::Database,
        properties: BTreeMap::from([
            ("datname".into(), "fixture".into()),
            ("server_version_num".into(), "180000".into()),
            ("counter_observed_at".into(), "2020-01-02T00:00:00Z".into()),
        ]),
        counters: vec![NativeCounterSample {
            key: "sessions".into(),
            value: MeasurementValue::count(9_007_199_254_740_993),
            unit: CounterUnit::Count,
            nature: CounterNature::Cumulative,
            scope: MeasurementScope::Database,
            reset: ResetMarker::At("2020-01-01T00:00:00Z".into()),
            native_object: "pg_stat_database".into(),
            native_name: "sessions".into(),
            native_instance: None,
            native_type: None,
        }],
    };
    ConnectionOutcomeSnapshot {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "fixture",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        context: ObservationReadContext::Collector {
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
        },
        sources: vec![StateSourceCoverage::observed("pg_stat_database".into(), 1, true)],
        observations: vec![ConnectionOutcomeObservation { source: "pg_stat_database".into(), counters }],
    }
}

#[test]
fn native_cumulative_count_uses_only_its_own_reset_and_clock_not_client_or_process_age() {
    let read = snapshot();
    assert!(read.is_valid());
    let rate = read.rate(ConnectionOutcomeMetricKind::SessionsEstablished).unwrap();
    assert_eq!(rate.seconds, 86400.0);
    assert_eq!(rate.per_second, 9007199254740993u64 as f64 / 86400.0);
    for reset in [
        ResetMarker::Unknown,
        ResetMarker::Generation("same-process".into()),
        ResetMarker::At("2020-01-02T00:00:01Z".into()),
        ResetMarker::At("2020-01-01T23:30:00Z".into()),
    ] {
        let mut invalid = read.clone();
        invalid.observations[0].counters.counters[0].reset = reset;
        assert!(invalid.rate(ConnectionOutcomeMetricKind::SessionsEstablished).is_none());
        assert_eq!(invalid.observations[0].counters.counters[0].value.integer(), Some(9007199254740993));
    }
}

#[test]
fn public_rates_reject_invalid_header_wrong_scope_foreign_database_and_duplicate_populations() {
    for mutation in ["count", "scope", "database", "state", "duplicate", "clock", "unzoned-clock"] {
        let mut read = snapshot();
        match mutation {
            "count" => read.sources[0].records = 0,
            "scope" => {
                read.observations[0].counters.scope = MeasurementScope::Server;
                read.observations[0].counters.counters[0].scope = MeasurementScope::Server;
            }
            "database" => {
                read.observations[0].counters.properties.insert("datname".into(), "other".into());
            }
            "state" => read.sources[0].state = SourceState::Unavailable,
            "duplicate" => {
                read.observations.push(read.observations[0].clone());
                read.sources[0].records = 2;
            }
            "clock" => {
                read.observations[0].counters.properties.insert("counter_observed_at".into(), "invalid".into());
            }
            "unzoned-clock" => {
                read.observations[0]
                    .counters
                    .properties
                    .insert("counter_observed_at".into(), "2020-01-02T00:00:00".into());
            }
            _ => unreachable!(),
        }
        assert!(!read.is_valid(), "{mutation}");
        assert!(read.rate(ConnectionOutcomeMetricKind::SessionsEstablished).is_none(), "{mutation}");
    }
}

#[test]
fn native_clock_requires_original_native_bounds_but_never_client_clock_containment() {
    let mut read = snapshot();
    assert!(read.is_valid(), "independent client and server clocks");
    read.context = ObservationReadContext::Native {
        context: Box::new(NativeReadContext {
            target: read.target.clone(),
            partition: SourcePartition::Target,
            observed_from: "2020-01-01T23:59:59Z".into(),
            observed_until: "2020-01-02T00:00:01Z".into(),
            database_writable: None,
        }),
    };
    assert!(read.is_valid());
    let ObservationReadContext::Native { context } = &mut read.context else { unreachable!() };
    context.observed_until = "2020-01-01T23:59:59Z".into();
    assert!(!read.is_valid());
    assert!(read.rate(ConnectionOutcomeMetricKind::SessionsEstablished).is_none());
}

#[test]
fn complete_and_partial_decodes_preserve_original_native_header_and_unmapped_rows() {
    let mut read = snapshot();
    read.sources[0].records = 2;
    assert!(!read.is_valid());
    assert!(read.is_valid_read(false));
    assert_eq!(read.sources[0].records, 2);
    let mut unrelated = read.observations[0].clone();
    unrelated.counters.identity = NativeIdentity::new("another-native-variable");
    read.observations.push(unrelated);
    assert!(read.is_valid());
    assert!(read.profile(&read.observations[1]).is_none());
    assert_eq!(read.sources[0].records, 2);
}

#[test]
fn metric_vocabulary_is_explicit_for_every_engine_and_unknown_sources_never_borrow_it() {
    let roster = culprit_portable_roster::builtin_roster();
    let read = snapshot();
    let native = &read.observations[0].counters;
    for engine in roster.engines().map(|owner| owner.id()) {
        assert!(
            crate::engines::native_spec_for_id(&engine)
                .pressure()
                .connection_outcome_profile("unknown-native-source", native)
                .is_none()
        );
        if engine != culprit_portable_roster::engine_ids::POSTGRES {
            assert!(
                crate::engines::native_spec_for_id(&engine)
                    .pressure()
                    .connection_outcome_profile("pg_stat_database", native)
                    .is_none()
            );
        }
    }
}

#[test]
fn a_saved_point_needs_the_same_outer_database_namespace_and_known_identity_without_shared_substitution() {
    let mut read = snapshot();
    let mut outer: Box<crate::SnapshotDraft> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
            .unwrap();
    outer.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
    outer.server.database = "fixture".into();
    let CollectionTarget::Database(database) = &mut read.target else { unreachable!() };
    database.incarnation = Some("original-native-database".into());
    outer.bind_identity(database.clone());
    assert!(outer.compare_target_namespace(&read.target).allows_comparison());
    for change in ["database", "engine", "incarnation", "missing", "unknown"] {
        let mut changed = outer.clone();
        match change {
            "database" => changed.server.database = "another".into(),
            "engine" => changed.server.engine = culprit_portable_roster::engine_ids::MYSQL,
            "incarnation" => {
                changed.identity.as_mut().unwrap().incarnation = Some("replacement-native-database".into())
            }
            "missing" => changed.identity = None,
            "unknown" => {
                changed.identity.as_mut().unwrap().location = culprit_model::identity::DatabaseLocation::Unknown
            }
            _ => unreachable!(),
        }
        assert!(!changed.compare_target_namespace(&read.target).allows_comparison(), "{change}");
    }
    read.target = CollectionTarget::Shared(SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::POSTGRES,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-system"),
        native: NativeIdentity::new("native-member"),
    });
    assert!(!outer.compare_target_namespace(&read.target).allows_comparison());
}

#[test]
fn the_connection_profile_is_selected_once_after_the_entire_population_matches() {
    use culprit_model::lookup_observer::observe;

    let mut read = snapshot();
    let mut second = read.observations[0].clone();
    second.counters.identity = second.counters.identity.qualified("member", "second");
    read.observations.push(second);
    read.sources[0].records = 2;
    for mutation in ["duplicate", "foreign", "missing"] {
        let mut bad = read.clone();
        match mutation {
            "duplicate" => bad.observations[1] = bad.observations[0].clone(),
            "foreign" => bad.observations[1].source = "different".into(),
            "missing" => bad.sources[0].records = 3,
            _ => unreachable!(),
        }
        let (valid, _, native) = observe(|| bad.is_valid());
        assert!(!valid, "{mutation}");
        assert_eq!(native, 0, "{mutation}");
    }

    let (valid, _, native) = observe(|| read.is_valid());
    assert!(valid);
    assert_eq!(native, 1);
    let (rates, _, native) = observe(|| read.rates());
    assert!(rates.is_empty(), "neither population owns a combined rate");
    assert_eq!(native, 1);
}

mod profile_pins;
