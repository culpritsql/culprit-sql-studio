//! What a shared copy says about where a read was taken, its sources and its counters.

use culprit_model::redact::{redact_counter_set, redact_identity, redact_resource_identity};
use culprit_model::resources::{ConnectionOutcomeObservation, ConnectionOutcomeProfile};
use culprit_model::time::canonical_time;
use culprit_model::{
    DatabaseIdentity, GrammarProfile, NativeQueryIdentity, NativeValue, REDACTED_PLACEHOLDER, Result, SourceOutcome,
    StateSourceCoverage, error_detail::CollectionStop, hide_secrets,
};

use crate::connection_outcomes::ConnectionOutcomeRead;
use crate::{
    CollectionTarget, NativeReadContext, ObservationReadContext, ShownStatements, SourcePartition,
    StatementCounterSample,
};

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

/// A source that a shared copy goes without, and why.
#[derive(Debug)]
pub struct SharingGap {
    pub source: &'static str,
    pub reason: culprit_model::i18n::Message,
}

/// The host's description of a read, as far as a shared copy of a scan changes it.
pub trait ShareRead {
    /// `None` if the read recorded more than its state and the role of its database. Nobody knows which names that holds.
    fn names_mut(&mut self) -> Option<ReadNames<'_>>;
}

/// The names in the description of a read.
pub struct ReadNames<'a> {
    pub target: &'a mut CollectionTarget,
    pub partition: &'a mut SourcePartition,
    pub source: &'a mut String,
    pub sources: &'a mut [StateSourceCoverage],
}

pub fn redact_target(target: &mut CollectionTarget) {
    match target {
        CollectionTarget::Database(identity) => redact_identity(identity),
        CollectionTarget::Shared(identity) => redact_resource_identity(identity),
        CollectionTarget::ConfiguredConnection(identity) => {
            hide_secrets([&mut identity.name]);
        }
    }
}

pub fn redact_partition(partition: &mut SourcePartition) {
    if let SourcePartition::InstanceLocal { member, epoch } = partition {
        if let Some(member) = member {
            redact_resource_identity(member);
        }
        hide_secrets(epoch);
    }
}

pub fn redact_read_context(context: &mut NativeReadContext) {
    redact_target(&mut context.target);
    redact_partition(&mut context.partition);
}

/// Redact one cumulative statement counter sample and recompute its stable identity key.
pub fn redact_statement_counter_sample(sample: &mut StatementCounterSample) -> Result<String> {
    if let Some(member) = &mut sample.member {
        redact_resource_identity(member);
    }
    redact_statement_identity(&mut sample.identity);
    sample.key()
}

fn redact_statement_identity(identity: &mut NativeQueryIdentity) {
    hide_secrets(std::iter::once(&mut identity.query_id).chain(identity.qualifiers.values_mut()));
}

/// The SQL that comes with counters. Its statements keep the same names as the counters in the shared copy.
pub fn redact_shown_statements(shown: &mut ShownStatements, grammar: &GrammarProfile) {
    shown.redact(grammar);
    for definition in &mut shown.definitions {
        redact_statement_identity(&mut definition.identity);
        hide_secrets(definition.context.values_mut().filter_map(NativeValue::shown_mut));
    }
}

/// Shares native connection counters. Only a property that the engine's profile declares shows its value.
pub fn redact_connection_outcomes(
    target: &mut CollectionTarget,
    context: &mut ObservationReadContext,
    sources: &mut [StateSourceCoverage],
    observations: &mut [ConnectionOutcomeObservation],
    profile_for: impl Fn(&ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile>,
) -> Result<()> {
    let invalid = || CollectionStop::InvalidPage.error();
    if !(ConnectionOutcomeRead { target, context, sources, observations }).is_valid(false, &profile_for) {
        return Err(invalid());
    }
    for row in observations.iter_mut() {
        let profile = profile_for(row);
        redact_counter_set(&mut row.counters)?;
        for (key, value) in &mut row.counters.properties {
            if profile
                .as_ref()
                .is_some_and(|profile| public_connection_property(profile, key, value, target.database()))
            {
                hide_secrets([value]);
            } else {
                *value = REDACTED_PLACEHOLDER.into();
            }
        }
        hide_secrets([&mut row.source]);
    }
    hide_secrets(sources.iter_mut().map(|source| &mut source.source));
    redact_target(target);
    if let ObservationReadContext::Native { context } = context {
        redact_read_context(context);
    }
    (ConnectionOutcomeRead { target, context, sources, observations })
        .is_valid(false, &profile_for)
        .then_some(())
        .ok_or_else(invalid)
}

fn public_connection_property(
    profile: &ConnectionOutcomeProfile,
    key: &str,
    value: &str,
    database: Option<&DatabaseIdentity>,
) -> bool {
    let fields = profile.properties;
    if fields.database == Some(key) {
        return database.is_some_and(|database| value == database.database.as_str());
    }
    if fields.server_version == Some(key) {
        return value.parse::<u32>().is_ok_and(|version| version.to_string() == value);
    }
    if fields.observed_at == Some(key) {
        return canonical_time(value).is_ok();
    }
    fields
        .availability_prefix
        .and_then(|prefix| key.strip_prefix(prefix))
        .is_some_and(|name| profile.declares_metric(name) && matches!(value, "true" | "false"))
}

/// Shares the rows and the coverage of one read. The host knows its rows and which words are its own.
pub trait ShareRows {
    type Row;
    fn observation(&mut self, row: &mut Self::Row);
    /// The name of a source, and why it has no answer.
    fn outcome(&mut self, source: &mut SourceOutcome);
}

/// A read with a scope of its own is about something that other databases share. A shared copy of a scan has no place to
/// say so, and leaves it out.
pub fn redact_wait_counters<Scope: crate::wait_semantics::snapshot::WaitCounterScope>(
    mut read: Box<crate::wait_semantics::snapshot::WaitCounterSnapshot<Scope>>,
    engine: &culprit_model::EngineId,
    wait_rules: &crate::wait_semantics::WaitRules,
) -> Result<Box<crate::wait_semantics::snapshot::WaitCounterSnapshot<Scope>>> {
    if read.checked_for(engine, wait_rules).is_none() || read.scope.is_some() {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(ObservationReadContext::Native { context }) = &mut read.context {
        redact_read_context(context);
    }
    hide_secrets(read.sources.iter_mut().map(|source| &mut source.source));
    for row in &mut read.observations {
        hide_secrets([&mut row.source, &mut row.wait_type]);
        if let culprit_model::ResetMarker::Generation(generation) = &mut row.reset {
            hide_secrets([generation]);
        }
    }
    read.checked_for(engine, wait_rules).ok_or_else(|| CollectionStop::InvalidPage.error())?;
    Ok(read)
}

pub fn redact_statement_work<Row: crate::StatementObservation>(
    mut read: Box<crate::StatementCounterSnapshot<Row>>,
    rows: &mut impl ShareRows<Row = Row>,
    mut samples_mut: impl FnMut(&mut Row) -> Option<(&mut String, &mut [StatementCounterSample])>,
) -> Result<Box<crate::StatementCounterSnapshot<Row>>> {
    if !read.is_valid_read(false) {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(context) = &mut read.context {
        redact_read_context(context);
    }
    hide_secrets([&mut read.source]);
    read.coverage.source.clone_from(&read.source);
    for row in &mut read.observations {
        rows.observation(row);
        let Some((key, samples)) = samples_mut(row) else {
            return Err(CollectionStop::InvalidPage.error());
        };
        for (place, sample) in samples.iter_mut().enumerate() {
            let own = redact_statement_counter_sample(sample)?;
            if place == 0 {
                *key = own;
            }
        }
    }
    read.is_valid_read(false).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use culprit_model::measurement::CounterUnit;
    use culprit_model::native_counters::{CounterNature, MeasurementValue, NativeCounterSample, NativeCounterSet};
    use culprit_model::resources::{
        ConnectionOutcomeAvailability, ConnectionOutcomeMetricKind, ConnectionOutcomeMetricSpec,
    };
    use culprit_model::runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit};
    use culprit_model::{
        EngineId, MeasurementScope, NativeIdentity, NativeQueryIdentity, ResetMarker, SharedResourceIdentity,
        SharedResourceKind,
    };

    use crate::StatementCounter;

    #[test]
    fn a_shared_read_and_its_counters_keep_the_same_names() {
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
            observed_at: culprit_model::UtcInstant::parse("2026-01-01T00:00:00Z").unwrap(),
            reset: ResetMarker::Unknown,
            totals: vec![StatementCounter {
                key: RuntimeMetricKey::Errors,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(7),
            }],
            distributions: Vec::new(),
        };
        let named = (context.clone(), sample.clone());
        redact_read_context(&mut context);
        let key = redact_statement_counter_sample(&mut sample).unwrap();
        assert_eq!(key, sample.key().unwrap());
        assert!(sample.matches_population(&context));
        assert_eq!((context, sample), named);
    }

    #[test]
    fn shared_connection_outcomes_keep_their_names_and_hide_an_unknown_property() {
        let owner = EngineId::from_static("fixture-owner");
        let mut target: CollectionTarget = DatabaseIdentity::server(owner, "fixture", "db.invalid", 5432, None).into();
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
                identity: NativeIdentity::new("conn_stats").qualified("oid", "oid-7"),
                scope: MeasurementScope::Database,
                counters: vec![NativeCounterSample {
                    key: "sessions_total".into(),
                    native_object: "conn_stats".into(),
                    native_name: "sessions_total".into(),
                    native_instance: Some("inst-2".into()),
                    native_type: None,
                    scope: MeasurementScope::Database,
                    unit: CounterUnit::Count,
                    nature: CounterNature::Cumulative,
                    value: MeasurementValue::count(12),
                    reset: ResetMarker::Generation("generation-3".into()),
                }],
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
                properties: BTreeMap::from([
                    ("datname".into(), "fixture".into()),
                    ("native_note".into(), "customer-804512".into()),
                ]),
            },
        }];
        let profile_for = |row: &ConnectionOutcomeObservation| {
            (row.source == "conn_stats").then(|| ConnectionOutcomeProfile {
                scope: MeasurementScope::Database,
                properties: culprit_model::resources::ConnectionOutcomeProperties {
                    database: Some("datname"),
                    ..Default::default()
                },
                metrics: vec![ConnectionOutcomeMetricSpec {
                    kind: ConnectionOutcomeMetricKind::SessionsEstablished,
                    native_key: "sessions_total",
                    availability: ConnectionOutcomeAvailability::Supported,
                }],
            })
        };
        redact_connection_outcomes(&mut target, &mut context, &mut sources, &mut observations, profile_for).unwrap();
        assert_eq!(observations[0].source, "conn_stats");
        assert_eq!(target.database().unwrap().database, "fixture");
        assert_eq!(observations[0].counters.properties.get("datname").map(String::as_str), Some("fixture"));
        let wire = serde_json::to_string(&(&target, &context, &sources, &observations)).unwrap();
        for name in ["db.invalid", "oid-7", "inst-2", "generation-3", "native_note"] {
            assert!(wire.contains(name), "hid {name}: {wire}");
        }
        assert!(!wire.contains("customer-804512"), "{wire}");
    }
}
