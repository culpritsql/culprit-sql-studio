//! Portable keyless redaction and sensitive-identity traversal for protocol capture contexts and rows.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use culprit_model::redact::{
    redact_identity_with, redact_resource_identity, visit_identity, visit_native_identity, visit_resource_identity,
};
use culprit_model::resources::{ConnectionOutcomeObservation, ConnectionOutcomeProfile};
use culprit_model::time::canonical_time;
use culprit_model::{
    DatabaseIdentity, ResetMarker, Result, SensitiveKind, StampLookup, StateSourceCoverage,
    error_detail::CollectionStop,
};

use crate::connection_outcomes::ConnectionOutcomeRead;
use crate::{CollectionTarget, NativeReadContext, ObservationReadContext, SourcePartition, StatementCounterSample};

/// Native policy decides whether the original receipt can be shared. The
/// composing snapshot records omissions in the same order as acquisition.
pub enum FactShareDisposition {
    Keep,
    /// A sample, selection or scope only belongs inside its owning read. It
    /// provides no snapshot evidence by itself, even if its key validates.
    OutsideSnapshot,
    DropAndRecordUnavailable {
        order: u8,
        source: &'static str,
        message: culprit_model::i18n::Message,
    },
}

/// Replace an entire recorded read when masking it would invalidate its receipt.
pub trait WithholdRecordedRead {
    fn withhold_for_sharing(&mut self, reason: culprit_model::i18n::Message);
}

pub fn redact_target(target: &mut CollectionTarget, lookup: &StampLookup<'_>) {
    match target {
        CollectionTarget::Database(identity) => redact_identity_with(identity, lookup),
        CollectionTarget::Shared(identity) => redact_resource_identity(identity, lookup),
        CollectionTarget::ConfiguredConnection(identity) => {
            identity.name = lookup.mask(SensitiveKind::ConnectionName, &identity.name);
        }
    }
}

pub fn visit_target(target: &CollectionTarget, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    match target {
        CollectionTarget::Database(identity) => visit_identity(identity, visit),
        CollectionTarget::Shared(identity) => visit_resource_identity(identity, visit),
        CollectionTarget::ConfiguredConnection(identity) => visit(SensitiveKind::ConnectionName, &identity.name),
    }
}

pub fn redact_partition(partition: &mut SourcePartition, lookup: &StampLookup<'_>) {
    if let SourcePartition::InstanceLocal { member, epoch } = partition {
        if let Some(member) = member {
            redact_resource_identity(member, lookup);
        }
        *epoch = epoch.as_deref().map(|value| lookup.mask(SensitiveKind::Epoch, value));
    }
}

pub fn visit_partition(partition: &SourcePartition, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let SourcePartition::InstanceLocal { member, epoch } = partition {
        if let Some(member) = member {
            visit_resource_identity(member, visit);
        }
        if let Some(epoch) = epoch {
            visit(SensitiveKind::Epoch, epoch);
        }
    }
}

pub fn redact_read_context(context: &mut NativeReadContext, lookup: &StampLookup<'_>) {
    redact_target(&mut context.target, lookup);
    redact_partition(&mut context.partition, lookup);
}

pub fn visit_read_context(context: &NativeReadContext, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_target(&context.target, visit);
    visit_partition(&context.partition, visit);
}

/// Redact one cumulative statement counter sample and recompute its stable identity key.
pub fn redact_statement_counter_sample(
    sample: &mut StatementCounterSample,
    lookup: &StampLookup<'_>,
) -> Result<String> {
    if let Some(member) = &mut sample.member {
        redact_resource_identity(member, lookup);
    }
    sample.identity.query_id = lookup.mask(SensitiveKind::QueryId, &sample.identity.query_id);
    for value in sample.identity.qualifiers.values_mut() {
        *value = lookup.mask(SensitiveKind::NativeQualifierValue, value);
    }
    sample.key()
}

pub fn visit_statement_counter_sample(sample: &StatementCounterSample, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(member) = &sample.member {
        visit_resource_identity(member, visit);
    }
    visit(SensitiveKind::QueryId, &sample.identity.query_id);
    for value in sample.identity.qualifiers.values() {
        visit(SensitiveKind::NativeQualifierValue, value);
    }
}

/// Share native connection-outcome counter schemas and meanings while removing physical source identifiers.
pub fn redact_connection_outcomes(
    target: &mut CollectionTarget,
    context: &mut ObservationReadContext,
    sources: &mut [StateSourceCoverage],
    observations: &mut [ConnectionOutcomeObservation],
    profile_for: impl Fn(&ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile>,
    lookup: &StampLookup<'_>,
) -> Result<()> {
    let invalid = || CollectionStop::InvalidPage.error();
    if !(ConnectionOutcomeRead { target, context, sources, observations }).is_valid(false, &profile_for) {
        return Err(invalid());
    }
    let known_sources = observations
        .iter()
        .filter(|row| profile_for(row).is_some())
        .map(|row| row.source.clone())
        .collect::<BTreeSet<_>>();
    let database = target.database().cloned();
    for row in observations.iter_mut() {
        let profile = profile_for(row);
        let known_schema = profile.is_some();
        let native_fields = profile
            .map(|profile| profile.metrics.into_iter().map(|metric| metric.native_key).collect::<Vec<_>>())
            .unwrap_or_default();
        redact_connection_outcome_row(row, known_schema, &native_fields, database.as_ref(), lookup)?;
    }
    for row in observations.iter_mut() {
        redact_connection_source(&mut row.source, &known_sources, lookup);
    }
    for source in sources.iter_mut() {
        redact_connection_source(&mut source.source, &known_sources, lookup);
    }
    redact_target(target, lookup);
    if let ObservationReadContext::Native { context } = context {
        redact_read_context(context, lookup);
    }
    (ConnectionOutcomeRead { target, context, sources, observations })
        .is_valid(false, &profile_for)
        .then_some(())
        .ok_or_else(invalid)
}

pub fn visit_connection_outcomes(
    target: &CollectionTarget,
    context: &ObservationReadContext,
    sources: &[StateSourceCoverage],
    observations: &[ConnectionOutcomeObservation],
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    visit_target(target, visit);
    if let ObservationReadContext::Native { context } = context {
        visit_read_context(context, visit);
    }
    for source in sources {
        visit(SensitiveKind::SourceName, &source.source);
    }
    for row in observations {
        visit(SensitiveKind::SourceName, &row.source);
        visit_native_identity(&row.counters.identity, visit);
        for key in row.counters.identity.qualifiers.keys() {
            visit(SensitiveKind::NativeQualifierKey, key);
        }
        for (key, value) in &row.counters.properties {
            visit(SensitiveKind::PropertyKey, key);
            visit(SensitiveKind::PropertyValue, value);
        }
        for counter in &row.counters.counters {
            visit(SensitiveKind::CounterKey, &counter.key);
            visit(SensitiveKind::CounterObject, &counter.native_object);
            visit(SensitiveKind::CounterName, &counter.native_name);
            if let Some(instance) = &counter.native_instance {
                visit(SensitiveKind::CounterInstance, instance);
            }
            if let Some(native_type) = &counter.native_type {
                visit(SensitiveKind::CounterType, native_type);
            }
            if let ResetMarker::Generation(generation) = &counter.reset {
                visit(SensitiveKind::ResetGeneration, generation);
            }
        }
    }
}

fn redact_connection_outcome_row(
    row: &mut ConnectionOutcomeObservation,
    known_schema: bool,
    native_fields: &[&str],
    database: Option<&DatabaseIdentity>,
    lookup: &StampLookup<'_>,
) -> Result<()> {
    if !known_schema {
        row.counters.identity.id = lookup.mask(SensitiveKind::NativeIdentity, &row.counters.identity.id);
    }
    // Profiles interpret the counter schema, never arbitrary native qualifier labels or values.
    redact_pairs(
        &mut row.counters.identity.qualifiers,
        SensitiveKind::NativeQualifierKey,
        SensitiveKind::NativeQualifierValue,
        lookup,
        |_, _| false,
    )?;
    redact_pairs(
        &mut row.counters.properties,
        SensitiveKind::PropertyKey,
        SensitiveKind::PropertyValue,
        lookup,
        |key, value| known_schema && public_connection_property(key, value, native_fields, database),
    )?;
    // Only the verified target name can retain this property key. Give it the same
    // pseudonym as the target, so database-scoped measurements remain verifiable.
    if let Some(name) = row.counters.properties.get_mut("datname") {
        *name = lookup.mask(SensitiveKind::DatabaseName, name);
    }
    for counter in &mut row.counters.counters {
        if !native_fields.contains(&counter.key.as_str()) {
            counter.key = lookup.mask(SensitiveKind::CounterKey, &counter.key);
        }
        if !known_schema || counter.native_object != row.source {
            counter.native_object = lookup.mask(SensitiveKind::CounterObject, &counter.native_object);
        }
        if !native_fields.contains(&counter.native_name.as_str()) {
            counter.native_name = lookup.mask(SensitiveKind::CounterName, &counter.native_name);
        }
        if let Some(value) = &mut counter.native_instance {
            *value = lookup.mask(SensitiveKind::CounterInstance, value);
        }
        if let Some(value) = &mut counter.native_type
            && !value.bytes().all(|byte| byte.is_ascii_digit())
        {
            *value = lookup.mask(SensitiveKind::CounterType, value);
        }
        if let ResetMarker::Generation(value) = &mut counter.reset {
            *value = lookup.mask(SensitiveKind::ResetGeneration, value);
        }
    }
    Ok(())
}

fn public_connection_property(
    key: &str,
    value: &str,
    native_fields: &[&str],
    database: Option<&DatabaseIdentity>,
) -> bool {
    match key {
        "datname" => database.is_some_and(|database| value == database.database.as_str()),
        "server_version_num" => !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "counter_observed_at" => canonical_time(value).is_ok(),
        key if key.strip_prefix("has_").is_some_and(|name| native_fields.contains(&name)) => {
            matches!(value, "true" | "false")
        }
        _ => false,
    }
}

fn redact_pairs(
    values: &mut BTreeMap<String, String>,
    key_kind: SensitiveKind,
    value_kind: SensitiveKind,
    lookup: &StampLookup<'_>,
    public: impl Fn(&str, &str) -> bool,
) -> Result<()> {
    let mut redacted = BTreeMap::new();
    for (key, value) in std::mem::take(values) {
        let (key, value) = if public(&key, &value) {
            (key, value)
        } else {
            (lookup.mask(key_kind, &key), lookup.mask(value_kind, &value))
        };
        match redacted.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
            Entry::Occupied(_) => return Err(CollectionStop::InvalidPage.error()),
        }
    }
    *values = redacted;
    Ok(())
}

fn redact_connection_source(source: &mut String, known_sources: &BTreeSet<String>, lookup: &StampLookup<'_>) {
    if !known_sources.contains(source.as_str()) {
        *source = lookup.mask(SensitiveKind::SourceName, source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::measurement::CounterUnit;
    use culprit_model::native_counters::{CounterNature, MeasurementValue, NativeCounterSample, NativeCounterSet};
    use culprit_model::resources::{
        ConnectionOutcomeAvailability, ConnectionOutcomeMetricKind, ConnectionOutcomeMetricSpec,
    };
    use culprit_model::runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit};
    use culprit_model::{
        EngineId, MeasurementScope, NativeIdentity, NativeQueryIdentity, RedactionStamps, RedactionToken,
        SharedResourceIdentity, SharedResourceKind,
    };

    use crate::StatementCounter;

    fn stamps_for(visit_fn: impl FnOnce(&mut dyn FnMut(SensitiveKind, &str))) -> RedactionStamps {
        let mut entries = BTreeMap::new();
        let mut next = 0u64;
        visit_fn(&mut |kind, raw| {
            entries.entry((kind, raw.to_owned())).or_insert_with(|| {
                next += 1;
                RedactionToken::parse(&format!("redacted-{next:064x}")).unwrap()
            });
        });
        RedactionStamps::from_entries(entries)
    }

    #[test]
    fn read_context_and_statement_counter_sample_visit_and_redact_consistently() {
        let owner = EngineId::from_static("fixture-owner");
        let member = SharedResourceIdentity {
            engine: owner.clone(),
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("cluster-a"),
            native: NativeIdentity::new("node-1").qualified("zone", "az-private"),
        };
        let mut context = NativeReadContext {
            target: DatabaseIdentity::server(owner, "shop", "private-host.invalid", 5432, None).into(),
            partition: SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: Some("epoch-9".into()) },
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            database_writable: Some(true),
        };
        let mut sample = StatementCounterSample {
            member: Some(member),
            identity: NativeQueryIdentity {
                query_id: "private-q-1".into(),
                qualifiers: BTreeMap::from([("schema".into(), "private-schema".into())]),
            },
            scope: MeasurementScope::Node,
            observed_at: "2026-01-01T00:00:00Z".into(),
            reset: ResetMarker::Unknown,
            totals: vec![StatementCounter {
                key: RuntimeMetricKey::Errors,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::Integer("7".into()),
            }],
            distributions: Vec::new(),
        };
        let stamps = stamps_for(|visit| {
            visit_read_context(&context, visit);
            visit_statement_counter_sample(&sample, visit);
        });
        redact_read_context(&mut context, &stamps.lookup());
        let key = redact_statement_counter_sample(&mut sample, &stamps.lookup()).unwrap();
        assert_eq!(key, sample.key().unwrap());
        assert!(sample.matches_population(&context));
        let wire = format!("{} {}", serde_json::to_string(&context).unwrap(), serde_json::to_string(&sample).unwrap());
        for secret in
            ["private-host.invalid", "cluster-a", "node-1", "az-private", "epoch-9", "private-q-1", "private-schema"]
        {
            assert!(!wire.contains(secret), "leaked {secret}");
        }
    }

    #[test]
    fn connection_outcomes_keep_known_schema_and_mask_private_fields() {
        let owner = EngineId::from_static("fixture-owner");
        let mut target: CollectionTarget =
            DatabaseIdentity::server(owner, "fixture", "private-db.invalid", 5432, None).into();
        let mut context = ObservationReadContext::Native {
            context: Box::new(NativeReadContext {
                target: target.clone(),
                partition: SourcePartition::Target,
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
                database_writable: Some(true),
            }),
        };
        let mut sources = vec![StateSourceCoverage::observed("conn_stats".into(), 1, true)];
        let mut observations = vec![ConnectionOutcomeObservation {
            source: "conn_stats".into(),
            counters: NativeCounterSet {
                identity: NativeIdentity::new("conn_stats").qualified("oid", "private-oid"),
                scope: MeasurementScope::Database,
                counters: vec![NativeCounterSample {
                    key: "sessions_total".into(),
                    native_object: "conn_stats".into(),
                    native_name: "sessions_total".into(),
                    native_instance: Some("private-inst".into()),
                    native_type: None,
                    scope: MeasurementScope::Database,
                    unit: CounterUnit::Count,
                    nature: CounterNature::Cumulative,
                    value: MeasurementValue::Integer("12".into()),
                    reset: ResetMarker::Generation("gen-private".into()),
                }],
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
                properties: BTreeMap::from([
                    ("datname".into(), "fixture".into()),
                    ("private_note".into(), "secret-connection-info".into()),
                ]),
            },
        }];
        let profile_for = |row: &ConnectionOutcomeObservation| {
            (row.source == "conn_stats").then(|| ConnectionOutcomeProfile {
                scope: MeasurementScope::Database,
                observed_at: Some("2026-01-01T00:00:00Z".into()),
                metrics: vec![ConnectionOutcomeMetricSpec {
                    kind: ConnectionOutcomeMetricKind::SessionsEstablished,
                    native_key: "sessions_total",
                    availability: ConnectionOutcomeAvailability::Supported,
                }],
            })
        };
        let stamps = stamps_for(|visit| visit_connection_outcomes(&target, &context, &sources, &observations, visit));
        redact_connection_outcomes(
            &mut target,
            &mut context,
            &mut sources,
            &mut observations,
            profile_for,
            &stamps.lookup(),
        )
        .unwrap();
        assert_eq!(observations[0].source, "conn_stats");
        let database = &target.database().unwrap().database;
        assert_eq!(database, &stamps.lookup().mask(SensitiveKind::DatabaseName, "fixture"));
        assert_ne!(database, "fixture");
        assert_eq!(observations[0].counters.properties.get("datname"), Some(database));
        let wire = serde_json::to_string(&(&target, &context, &sources, &observations)).unwrap();
        for secret in [
            "private-db.invalid",
            "private-oid",
            "private-inst",
            "gen-private",
            "private_note",
            "secret-connection-info",
        ] {
            assert!(!wire.contains(secret), "leaked {secret}");
        }
    }
}
