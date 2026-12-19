//! Portable keyless redaction and sensitive-identity traversal for protocol capture contexts and rows.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use culprit_model::redact::{
    project_counter_labels, redact_identity_with, redact_resource_identity, visit_identity, visit_resource_counter_set,
    visit_resource_identity,
};
use culprit_model::resources::{ConnectionOutcomeObservation, ConnectionOutcomeProfile};
use culprit_model::time::canonical_time;
use culprit_model::{
    DatabaseIdentity, Result, SensitiveKind, StampLookup, StateSourceCoverage, error_detail::CollectionStop,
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
    let mut known_sources = BTreeSet::new();
    for row in observations.iter_mut() {
        let profile = profile_for(row);
        if profile.is_some() {
            known_sources.insert(row.source.clone());
        }
        redact_connection_outcome_row(row, profile.as_ref(), target.database(), lookup)?;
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
        visit_resource_counter_set(&row.counters, visit);
    }
}

fn redact_connection_outcome_row(
    row: &mut ConnectionOutcomeObservation,
    profile: Option<&ConnectionOutcomeProfile>,
    database: Option<&DatabaseIdentity>,
    lookup: &StampLookup<'_>,
) -> Result<()> {
    if profile.is_none() {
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
        |key, value| profile.is_some_and(|profile| public_connection_property(profile, key, value, database)),
    )?;
    // A verified database name uses the target's pseudonym on both sides.
    if let Some(key) = profile.and_then(|profile| profile.properties.database)
        && let Some(name) = row.counters.properties.get_mut(key)
    {
        *name = lookup.mask(SensitiveKind::DatabaseName, name);
    }
    // A display label may be private even for a recognized metric. Check
    // names and keys independently while preserving every native ratio link.
    project_counter_labels(
        &mut row.counters,
        SensitiveKind::CounterObject,
        |_, _| false,
        |kind, value| {
            let public = profile.is_some_and(|profile| match kind {
                SensitiveKind::CounterKey | SensitiveKind::CounterName => profile.declares_metric(value),
                SensitiveKind::CounterObject => row.source == value,
                _ => false,
            });
            if public { value.to_owned() } else { lookup.mask(kind, value) }
        },
    )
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

/// Engine-declared source naming, error, and counter vocabulary hooks for [`SourceLabels`].
pub trait SourceLabelPolicy {
    fn is_registered_source(&self, source: &str) -> bool;
    fn is_public_evidence_issue(&self, source: &str, key: &str) -> bool;
    fn public_statement_error(&self, profile: &culprit_model::Profile, error: &str) -> Option<String>;
    fn transaction_states(&self) -> &'static [&'static str];
    fn declares_replication_counter(&self, key: &str, native_name: &str) -> bool;
}

/// The same mapping covers the native header, row and attached coverage.
pub trait SourceLabelProjector {
    type Row;
    fn name(&mut self, raw: &str) -> String;
    fn observation(&mut self, row: &mut Self::Row);
    /// Publish all labels of one read together, or release them all on refusal.
    fn try_read<T>(&mut self, project: impl FnOnce(&mut Self) -> Result<T>) -> Result<T>;
}

pub struct SourceLabels<'a, 's, P> {
    policy: P,
    lookup: &'a StampLookup<'s>,
    detached: culprit_model::redact::DetachedLabels,
}

impl<'a, 's, P: SourceLabelPolicy> SourceLabels<'a, 's, P> {
    pub fn new(policy: P, lookup: &'a StampLookup<'s>) -> Self {
        Self { policy, lookup, detached: culprit_model::redact::DetachedLabels::default() }
    }

    pub fn policy(&self) -> &P {
        &self.policy
    }

    pub fn try_read<T>(&mut self, project: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        Self::try_read_with_owner(self, |labels| labels, project)
    }

    /// Project through a host's row adapter. Borrow its labels only for the checkpoint
    /// and rollback so the adapter can use them normally while projecting the read.
    pub fn try_read_with_owner<Owner, T>(
        owner: &mut Owner,
        labels: impl Fn(&mut Owner) -> &mut Self,
        project: impl FnOnce(&mut Owner) -> Result<T>,
    ) -> Result<T> {
        let start = labels(owner).detached.checkpoint();
        let result = project(owner);
        if result.is_err() {
            labels(owner).detached.rollback(start);
        }
        result
    }

    pub fn statement_error(&self, profile: &culprit_model::Profile, error: &str) -> String {
        self.policy.public_statement_error(profile, error).unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.into())
    }

    pub fn transaction_states(&self) -> &'static [&'static str] {
        self.policy.transaction_states()
    }

    pub fn project_replication(
        &mut self,
        sample: &mut culprit_model::replication::NativeReplicationSample,
    ) -> Result<()> {
        let lookup = self.lookup;
        let mut names = Vec::new();
        for counter in &sample.measurements.counters {
            names.push((counter.key.clone(), counter.native_name.clone()));
        }
        for gap in &sample.measurements.ratio_gaps {
            names.push((gap.key.clone(), gap.native_name.clone()));
        }
        let declared: BTreeSet<(String, String)> =
            names.into_iter().filter(|(key, name)| self.policy.declares_replication_counter(key, name)).collect();
        culprit_model::redact::redact_native_replication_with_labels(
            sample,
            lookup,
            |kind, value| self.project(kind, value),
            |key, name| declared.contains(&(key.to_owned(), name.to_owned())),
        )
    }

    pub fn name(&mut self, source: &str) -> String {
        if self.policy.is_registered_source(source) {
            return source.to_owned();
        }
        self.detached.distinct(SensitiveKind::SourceName, source, self.lookup)
    }

    pub fn project(&mut self, kind: SensitiveKind, value: &str) -> String {
        match kind {
            SensitiveKind::SourceName => self.name(value),
            _ => self.detached.distinct(kind, value, self.lookup),
        }
    }

    pub fn public_evidence_issue(&self, source: &str, message: Option<&culprit_model::i18n::Message>) -> bool {
        let Some(culprit_model::i18n::Message::Catalog { key, arguments }) = message else { return false };
        arguments.is_empty() && self.policy.is_public_evidence_issue(source, key.as_str())
    }

    pub fn note(
        &mut self,
        note: &mut culprit_model::CollectorNote,
        grammar: &culprit_model::dialect::grammar::GrammarProfile,
        omitted: impl FnOnce() -> culprit_model::i18n::Message,
    ) {
        if note.table.is_none() && self.public_evidence_issue(&note.collector, note.message.source()) {
            note.refresh_language();
        } else {
            note.message.set(omitted());
        }
        note.collector = self.name(&note.collector);
        note.table = note
            .table
            .as_deref()
            .and_then(|table| culprit_model::sql::redact_identifier_chain_for_grammar(table, grammar));
    }

    pub fn outcome(
        &mut self,
        source: &mut culprit_model::coverage::SourceOutcome,
        omitted: impl FnOnce() -> culprit_model::i18n::Message,
    ) {
        if self.public_evidence_issue(
            &source.source,
            source.reason.as_ref().and_then(culprit_model::LocalizedText::source),
        ) {
            source.refresh_language();
        } else if let Some(reason) = &mut source.reason {
            reason.set(omitted());
        }
        source.source = culprit_model::SourceId::try_from(self.name(&source.source))
            .expect("a valid source ID or a bounded public label");
    }

    #[allow(clippy::too_many_arguments)]
    pub fn redact_observation_envelope(
        &mut self,
        is_valid_sample: bool,
        has_provider_sample_key: bool,
        key: &mut String,
        window: &mut Option<culprit_model::ObservationWindow>,
        identity: &mut Option<culprit_model::NativeIdentity>,
        source: &mut crate::ObservedSourceId,
        coverage: &mut Option<culprit_model::coverage::SourceOutcome>,
        omitted: impl FnOnce() -> culprit_model::i18n::Message,
    ) {
        if !is_valid_sample {
            key.clear();
            *window = None;
        } else if has_provider_sample_key {
            *key = self.project(SensitiveKind::ObservationId, key);
        }
        *identity = None;
        *source = self.name(source).into();
        if let Some(coverage) = coverage {
            self.outcome(coverage, omitted);
        }
    }
}

pub fn redact_wait_stat(
    wait: &mut culprit_model::waits::NamedWait,
    wait_rules: &crate::wait_semantics::WaitRules,
    matches_display_label: impl Fn(&str) -> bool,
) {
    if culprit_model::wait_categories::known_category_class(&wait.category).is_none() {
        wait.category = culprit_model::REDACTED_PLACEHOLDER.into();
    }
    if let Some(name) = &wait.wait_type
        && culprit_model::wait_categories::known_category_class(name).is_none()
        && wait_rules.mechanism(name).is_none()
        && !matches_display_label(name)
    {
        wait.wait_type = None;
    }
}

pub fn redact_wait_counters<Authority: crate::wait_semantics::snapshot::WaitCounterAuthority>(
    mut read: Box<crate::wait_semantics::snapshot::WaitCounterSnapshot<Authority>>,
    engine: &culprit_model::EngineId,
    wait_rules: &crate::wait_semantics::WaitRules,
    lookup: &StampLookup<'_>,
    mut rename_source: impl FnMut(&str) -> String,
) -> Result<Box<crate::wait_semantics::snapshot::WaitCounterSnapshot<Authority>>> {
    if read.checked_for(engine, wait_rules).is_none() || read.pool_current.is_some() {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(ObservationReadContext::Native { context }) = &mut read.context {
        redact_read_context(context, lookup);
    }
    for source in &mut read.sources {
        source.source = rename_source(&source.source);
    }
    for row in &mut read.observations {
        row.source = rename_source(&row.source);
        if wait_rules.mechanism(&row.wait_type).is_none() {
            row.wait_type = lookup.mask(SensitiveKind::WaitType, &row.wait_type);
        }
        if let culprit_model::ResetMarker::Generation(generation) = &mut row.reset {
            *generation = lookup.mask(SensitiveKind::ResetGeneration, generation);
        }
    }
    read.checked_for(engine, wait_rules).ok_or_else(|| CollectionStop::InvalidPage.error())?;
    Ok(read)
}

pub fn visit_wait_counters<Authority>(
    read: &crate::wait_semantics::snapshot::WaitCounterSnapshot<Authority>,
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    if let Some(ObservationReadContext::Native { context }) = &read.context {
        visit_read_context(context, visit);
    }
    for source in &read.sources {
        visit(SensitiveKind::SourceName, &source.source);
    }
    for row in &read.observations {
        visit(SensitiveKind::SourceName, &row.source);
        visit(SensitiveKind::WaitType, &row.wait_type);
        if let culprit_model::ResetMarker::Generation(generation) = &row.reset {
            visit(SensitiveKind::ResetGeneration, generation);
        }
    }
}

pub fn redact_statement_work<Row: crate::StatementObservation>(
    mut read: Box<crate::StatementCounterSnapshot<Row>>,
    lookup: &StampLookup<'_>,
    sources: &mut impl SourceLabelProjector<Row = Row>,
    mut sample_mut: impl FnMut(&mut Row) -> Option<(&mut String, &mut StatementCounterSample)>,
) -> Result<Box<crate::StatementCounterSnapshot<Row>>> {
    if !read.is_valid_read(false) {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(context) = &mut read.context {
        redact_read_context(context, lookup);
    }
    read.source = sources.name(&read.source);
    read.coverage.source.clone_from(&read.source);
    for row in &mut read.observations {
        sources.observation(row);
        let Some((key, sample)) = sample_mut(row) else {
            return Err(CollectionStop::InvalidPage.error());
        };
        *key = redact_statement_counter_sample(sample, lookup)?;
    }
    read.is_valid_read(false).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub fn visit_statement_work<Row>(
    read: &crate::StatementCounterSnapshot<Row>,
    visit_row: impl Fn(&Row, &mut dyn FnMut(SensitiveKind, &str)),
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    visit(SensitiveKind::SourceName, &read.source);
    if let Some(context) = &read.context {
        visit_read_context(context, visit);
    }
    for row in &read.observations {
        visit_row(row, visit);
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
        EngineId, MeasurementScope, NativeIdentity, NativeQueryIdentity, RedactionStamps, RedactionToken, ResetMarker,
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
            observed_at: culprit_model::UtcInstant::parse("2026-01-01T00:00:00Z").unwrap(),
            reset: ResetMarker::Unknown,
            totals: vec![StatementCounter {
                key: RuntimeMetricKey::Errors,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(7),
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
                    value: MeasurementValue::count(12),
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
