use super::{ConnectionOutcomeSnapshot, ResetMarker, redact};
use crate::redact::visit;
use culprit_model::{
    MeasurementScope,
    identity::DatabaseIdentity,
    resources::{ConnectionOutcomeMetricKind, ConnectionOutcomeObservation},
};
use culprit_model::{RedactionStamps, StampLookup};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::ObservationReadContext;
use std::collections::BTreeMap;

fn stamp(read: &ConnectionOutcomeSnapshot) -> RedactionStamps {
    visit::test_stamps::stamps_for(|record| visit::visit_connection_outcomes(read, record))
}

fn sample() -> Box<ConnectionOutcomeSnapshot> {
    let row = ConnectionOutcomeObservation {
        source: "pg_stat_database".into(),
        counters: NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new("pg_stat_database")
                .qualified("dbid", "private-oid")
                .qualified("member", "private-physical-member"),
            scope: MeasurementScope::Database,
            properties: BTreeMap::from([
                ("datname".into(), "fixture".into()),
                ("server_version_num".into(), "180000".into()),
                ("counter_observed_at".into(), "2020-01-02T00:00:00Z".into()),
                ("private_metadata".into(), "postgres://user:secret@private-native-host".into()),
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
        },
    };
    Box::new(ConnectionOutcomeSnapshot {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "fixture",
            "private-native-host",
            5432,
            Some("private-native-incarnation".into()),
        )
        .into(),
        context: ObservationReadContext::Collector {
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
        },
        sources: vec![StateSourceCoverage::observed("pg_stat_database".into(), 1, true)],
        observations: vec![row],
    })
}

#[test]
fn shared_connection_counts_keep_their_rate_and_the_server_they_were_read_from() {
    let read = sample();
    let before = read.rate(ConnectionOutcomeMetricKind::SessionsEstablished);
    let stamps = stamp(&read);
    let redacted = redact(read, &stamps.lookup()).unwrap();
    assert_eq!(redacted.rate(ConnectionOutcomeMetricKind::SessionsEstablished), before);
    let json = serde_json::to_string(&redacted).unwrap();
    for name in ["private-oid", "private-physical-member", "private-native-incarnation"] {
        assert!(json.contains(name), "{name}");
    }
    assert!(!json.contains("user:secret"));
    assert_eq!(serde_json::to_string(&redact(redacted, &StampLookup::shared()).unwrap()).unwrap(), json);
}

#[test]
fn a_property_of_another_engine_keeps_its_value_hidden() {
    let mut read = sample();
    read.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MYSQL, "fixture", "fixture.invalid", 3306, None)
            .into();
    read.sources = vec![StateSourceCoverage::observed("global-status".into(), 1, false)];
    let row = &mut read.observations[0];
    row.source = "global-status".into();
    row.counters.identity = NativeIdentity::new("Connections");
    row.counters.scope = MeasurementScope::Server;
    row.counters.properties = BTreeMap::from([
        ("server_version_num".into(), "914726".into()),
        ("has_Connections".into(), "true".into()),
        ("counter_observed_at".into(), "2024-06-02T03:04:05Z".into()),
        ("datname".into(), "fixture".into()),
    ]);
    let counter = &mut row.counters.counters[0];
    counter.key = "Connections".into();
    counter.native_name = "Connections".into();
    counter.native_object = row.source.clone();
    counter.scope = MeasurementScope::Server;
    assert!(read.is_valid());
    let stamps = stamp(&read);
    let shared = redact(read.clone(), &stamps.lookup()).unwrap();
    let point = &shared.observations[0];
    assert!(shared.is_valid());
    assert_eq!(point.counters.counters, read.observations[0].counters.counters);
    assert_eq!(shared.profile(point).unwrap().metrics[0].kind, ConnectionOutcomeMetricKind::ConnectionAttempts);
    assert!(shared.rate(ConnectionOutcomeMetricKind::ConnectionAttempts).is_none());
    let fields = serde_json::to_string(&point.counters.properties).unwrap();
    for (name, value) in &read.observations[0].counters.properties {
        assert!(!fields.contains(value), "{name}");
    }
}

#[test]
fn a_property_with_an_invalid_value_keeps_it_hidden() {
    let mut read = sample();
    let properties = &mut read.observations[0].counters.properties;
    properties.insert("server_version_num".into(), "48917268349172".into());
    properties.insert("has_sessions".into(), "private-presence".into());
    properties.remove("counter_observed_at");
    properties.remove("datname");
    assert!(read.is_valid());
    let stamps = stamp(&read);
    let shared = redact(read, &stamps.lookup()).unwrap();
    assert!(shared.is_valid());
    let point = &shared.observations[0];
    assert!(shared.profile(point).is_some());
    assert!(shared.rate(ConnectionOutcomeMetricKind::SessionsEstablished).is_none());
    let fields = serde_json::to_string(&point.counters.properties).unwrap();
    for invalid in ["48917268349172", "private-presence"] {
        assert!(!fields.contains(invalid), "{invalid}");
    }
}

#[test]
fn a_shared_connection_ratio_keeps_the_inputs_it_refers_to() {
    use culprit_model::native_counters::{CounterRatioGap, CounterRatioKind, CounterRatioSupport, NativeCounterRatio};
    let mut read = sample();
    let point = &mut read.observations[0].counters;
    point.ratio_gaps.push(CounterRatioGap {
        key: "private-rejected-key".into(),
        raw_value: "-77".into(),
        native_object: "private-ratio-object".into(),
        native_name: "private-ratio-name".into(),
        native_instance: Some("private-ratio-instance".into()),
        native_type: "537003264".into(),
    });
    point.ratios.push(NativeCounterRatio {
        kind: CounterRatioKind::BufferCacheHit,
        numerator: Some(point.ratio_gaps[0].key.clone()),
        base: None,
        support: CounterRatioSupport::Unknown,
        observed_at: None,
    });
    assert!(read.is_valid());
    let shared = redact(read.clone(), &stamp(&read).lookup()).unwrap();
    let [shared, point] = [&shared, &read].map(|read| &read.observations[0].counters);
    assert_eq!((&shared.ratios, &shared.ratio_gaps), (&point.ratios, &point.ratio_gaps));
}

#[test]
fn invalid_original_identity_is_withheld_with_a_stable_visible_gap_when_sharing() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
    let mut read = sample();
    read.observations[0].counters.identity.id.clear();
    assert!(!read.is_valid_read(false));
    snapshot.pressure.get_or_insert_default().native.connection_outcomes = Some(read);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(shared.pressure.as_ref().unwrap().native.connection_outcomes.is_none());
    let source = shared.sources.iter().find(|source| source.source == crate::source_id::SESSIONS).unwrap();
    assert_eq!(source.state, culprit_model::coverage::SourceState::Unavailable);
    assert_eq!(
        source.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
        Some(culprit_model::message!("view.connection_outcomes.invalid"))
    );
    assert!(shared.notes.iter().any(|note| note.collector == crate::source_id::SESSIONS));
    let json = serde_json::to_string(&shared).unwrap();
    assert!(!json.contains("private-native-host"));
    assert!(!json.contains("user:secret"));
    assert_eq!(
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap(),
        serde_json::to_value(shared).unwrap()
    );
}

#[test]
fn a_forged_public_issue_with_private_arguments_is_still_masked() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.record_unavailable_evidence(
        crate::source_id::SESSIONS,
        culprit_model::i18n::Message::catalog(
            culprit_model::key!("view.connection_outcomes.invalid"),
            &[("private", culprit_model::i18n::MessageValue::Text("private-argument-canary".into()))],
        ),
    );
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-argument-canary"));
    let source = shared.sources.iter().find(|source| source.source == crate::source_id::SESSIONS).unwrap();
    assert_eq!(source.state, culprit_model::coverage::SourceState::Unavailable);
    let reason = source.reason.as_ref().unwrap();
    assert_eq!(reason.source(), Some(&culprit_model::message!("core.redact.collection_omitted")));
    assert_eq!(reason.text(), culprit_model::t!("core.redact.collection_omitted"));
}

fn unmapped_row(source: &str, identity: &str) -> ConnectionOutcomeObservation {
    let mut row = sample().observations.remove(0);
    row.source = source.into();
    row.counters.identity = NativeIdentity::new(identity).qualified("private-qualifier-key", "private-qualifier-value");
    row.counters.properties = BTreeMap::from([(
        "/private/property-key".into(),
        "postgres://private-login:private-password@private-unmapped-host".into(),
    )]);
    let counter = &mut row.counters.counters[0];
    counter.key = "/private/counter-key".into();
    counter.native_object = "/private/native-object".into();
    counter.native_name = "postgres://private-login:private-password@private-counter-name".into();
    counter.native_instance = Some("private-counter-instance".into());
    counter.native_type = Some("private-counter-type".into());
    counter.reset = ResetMarker::Generation("private-reset-generation".into());
    row
}

fn add_row(read: &mut ConnectionOutcomeSnapshot, row: ConnectionOutcomeObservation) {
    if let Some(source) = read.sources.iter_mut().find(|source| source.source == row.source) {
        source.records += 1;
    } else {
        read.sources.push(StateSourceCoverage::observed(row.source.clone(), 1, false));
    }
    read.observations.push(row);
}

#[test]
fn shared_connection_counts_keep_their_names_and_hide_a_password_in_one() {
    let mut read = sample();
    let mapped = &mut read.observations[0];
    mapped.counters.identity.qualifiers.insert("/private/qualifier-key".into(), "private-qualifier-value".into());
    mapped.counters.properties.insert("has_sessions".into(), "true".into());
    mapped.counters.properties.insert("/private/property-key".into(), "private-property-value".into());
    let known = &mut mapped.counters.counters[0];
    known.native_object = "postgres://private-login:private-password@private-object-host".into();
    known.native_name = "/private/native-name".into();
    let mut active = known.clone();
    let mut extra = known.clone();
    active.key = "active_time".into();
    active.native_object = mapped.source.clone();
    active.native_name = "active_time".into();
    active.value = MeasurementValue::Real(123456.125);
    active.unit = CounterUnit::Milliseconds;
    extra.key = "/private/extra-counter-key".into();
    extra.value = MeasurementValue::count(u64::MAX);
    mapped.counters.counters.extend([active, extra]);
    add_row(&mut read, unmapped_row("private-native-source/path", "private-native-identity"));
    assert!(read.is_valid());
    let original = serde_json::to_value(&read).unwrap();
    let rate = read.rate(ConnectionOutcomeMetricKind::SessionsEstablished).unwrap();
    let measurements = |read: &ConnectionOutcomeSnapshot| {
        read.observations
            .iter()
            .map(|row| {
                row.counters
                    .counters
                    .iter()
                    .map(|counter| (counter.value.clone(), counter.unit, counter.nature, counter.scope))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    let stamps = stamp(&read);
    let lookup = stamps.lookup();
    let redacted = redact(read.clone(), &lookup).unwrap();
    assert!(redacted.is_valid());
    assert_eq!(measurements(&redacted), measurements(&read));
    assert_eq!(redacted.rate(ConnectionOutcomeMetricKind::SessionsEstablished), Some(rate));
    assert_eq!(redacted.sources.iter().map(|source| source.records).collect::<Vec<_>>(), vec![1, 1]);
    let mapped = &redacted.observations[0];
    assert_eq!(mapped.source, "pg_stat_database");
    assert_eq!(mapped.counters.identity.id, "pg_stat_database");
    assert_eq!(mapped.counters.counters[0].key, "sessions");
    let active = &mapped.counters.counters[1];
    assert_eq!(
        (active.key.as_str(), active.native_name.as_str(), active.native_object.as_str()),
        ("active_time", "active_time", "pg_stat_database")
    );
    let database = &redacted.target.database().unwrap().database;
    assert_eq!(database, "fixture");
    assert_eq!(mapped.counters.properties.get("datname"), Some(database));
    for key in ["server_version_num", "counter_observed_at", "has_sessions"] {
        assert_eq!(mapped.counters.properties.get(key), read.observations[0].counters.properties.get(key));
    }
    let unmapped = &redacted.observations[1];
    assert_eq!(unmapped.source, "private-native-source/path");
    assert_eq!(redacted.sources[1].source, unmapped.source);
    assert!(redacted.profile(unmapped).is_none());
    let json = serde_json::to_string(&redacted).unwrap();
    for hidden in ["user:secret", "private-password", "private-property-value"] {
        assert!(!json.contains(hidden), "{hidden}");
    }
    assert!(json.contains("9007199254740993") && json.contains("18446744073709551615"));
    assert_eq!(
        serde_json::to_value(redact(redacted, &StampLookup::shared()).unwrap()).unwrap(),
        serde_json::from_str::<serde_json::Value>(&json).unwrap()
    );
    assert_eq!(serde_json::to_value(read).unwrap(), original);
}

#[test]
fn an_unknown_row_does_not_hide_a_source_that_another_row_proves() {
    let mut read = sample();
    add_row(&mut read, unmapped_row("pg_stat_database", "private-unrecognized-schema"));
    assert!(read.is_valid());
    let stamps = stamp(&read);
    let redacted = redact(read, &stamps.lookup()).unwrap();
    assert_eq!(redacted.sources[0].source, "pg_stat_database");
    assert_eq!(redacted.sources[0].records, 2);
    assert!(redacted.observations.iter().all(|row| row.source == "pg_stat_database"));
    assert!(redacted.profile(&redacted.observations[0]).is_some());
    assert!(redacted.profile(&redacted.observations[1]).is_none());
}
