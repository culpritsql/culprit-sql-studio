//! Single typed observation envelope carried on [`crate::SnapshotDraft::observations`], [`crate::telemetry::TelemetryRecord::Operational`],
//! and [`crate::telemetry::CapturedOperationalRead`].
//!
//! Portable observations use engine-free [`ObservationBody`] variants (`Space`, `Counter`, `Sequence`, `Posture`, …)
//! so shared checks, views, synthesis, and UI never name an engine. Engine-specific records sit inside
//! [`ObservationBody::Engine`] ([`crate::facts::EngineFact`]), which only `<engine>` modules may open.
//! Samples produced by an owner-declared read retain their typed witness in [`ObservationBody::DeclaredSample`].

use std::borrow::Borrow;
use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::facts::EngineFact;
use crate::operations::{IndexUsageScope, LoggedFailure, OperationalCounter, SequenceCapacity, SpaceUsage};
use crate::telemetry::{
    CollectionStop, DefinitionContentKind, DefinitionReference, DiagnosticRevision, NativeCatalogCounters,
    NativeCounterSample, NativeCounterSet, NativeIdentity, OperationalSpace, SnapshotDataset, StatementCounterSample,
    StatementCounterSnapshot, StatementRuntimeDistribution, TelemetryStream, valid_key,
};
use crate::{
    FileScope, MeasurementScope, PostureSnapshot, RecordedProviderAcquisition, RecordedSourceAcquisition, Result,
    SourceOutcome,
};

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::ObservationWindow;

/// Provider-registered source identifier on an [`Observation`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(transparent)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SourceId(pub String);

impl SourceId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl Deref for SourceId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SourceId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for SourceId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl From<&str> for SourceId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<&String> for SourceId {
    fn from(value: &String) -> Self {
        Self(value.clone())
    }
}

impl From<String> for SourceId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<SourceId> for String {
    fn from(value: SourceId) -> Self {
        value.0
    }
}

impl PartialEq<&str> for SourceId {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<str> for SourceId {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<String> for SourceId {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

impl PartialEq<&String> for SourceId {
    fn eq(&self, other: &&String) -> bool {
        self.0 == **other
    }
}

impl PartialEq<SourceId> for String {
    fn eq(&self, other: &SourceId) -> bool {
        *self == other.0
    }
}

impl PartialEq<SourceId> for &str {
    fn eq(&self, other: &SourceId) -> bool {
        *self == other.0
    }
}

impl fmt::Display for SourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn default_observation_scope() -> MeasurementScope {
    MeasurementScope::Database
}

pub(crate) const SOURCE_ACQUISITION: &str = "source-acquisition";
pub(crate) const PROVIDER_ACQUISITION: &str = "provider-acquisition";

/// One source-qualified observation recorded in [`crate::SnapshotDraft::observations`],
/// [`crate::telemetry::TelemetryRecord::Operational`], and [`crate::telemetry::CapturedOperationalRead`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct Observation {
    pub source: SourceId,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(default = "default_observation_scope")]
    pub scope: MeasurementScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub identity: Option<NativeIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub window: Option<ObservationWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub coverage: Option<SourceOutcome>,
    pub body: ObservationBody,
}

impl Observation {
    pub fn from_space(space: SpaceUsage) -> Self {
        let scope = match space.scope {
            FileScope::Database => MeasurementScope::Database,
            FileScope::Server => MeasurementScope::Server,
        };
        let src = match space.kind {
            crate::FileKind::Log => crate::source_id::LOG_CAPACITY,
            crate::FileKind::Temp => crate::source_id::TEMP_CAPACITY,
            _ => crate::source_id::FILE_CAPACITY,
        };
        Self::new(src, scope, ObservationBody::Space(space))
    }

    pub fn from_sequence(sequence: SequenceCapacity) -> Self {
        Self::database(crate::source_id::SEQUENCE_CAPACITY, ObservationBody::Sequence(sequence))
    }

    pub fn new(source: impl Into<SourceId>, scope: MeasurementScope, body: ObservationBody) -> Self {
        Self { source: source.into(), key: String::new(), scope, identity: None, window: None, coverage: None, body }
    }

    pub fn sample(source: impl Into<SourceId>, key: impl Into<String>, body: ObservationBody) -> Self {
        let scope = body.default_sample_scope();
        Self { source: source.into(), key: key.into(), scope, identity: None, window: None, coverage: None, body }
    }

    pub fn engine_sample(source: impl Into<SourceId>, key: impl Into<String>, fact: EngineFact) -> Self {
        Self::sample(source, key, ObservationBody::Engine(fact))
    }

    pub(crate) fn checked_engine_sample(
        source: impl Into<SourceId>,
        key: String,
        fact: impl Into<EngineFact>,
    ) -> Result<Self> {
        let observation = Self::engine_sample(source, key, fact.into());
        observation
            .is_valid_sample()
            .then_some(observation)
            .ok_or_else(|| crate::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn declared_sample(sample: DeclaredSample) -> Self {
        let (source, key) = sample.coordinates();
        Self::sample(source.to_owned(), key.to_owned(), ObservationBody::DeclaredSample(sample))
    }

    pub fn from_counters(source: impl Into<SourceId>, counters: NativeCounterSet) -> Result<Self> {
        let key = counters.key()?;
        let scope = counters.scope;
        let observation = Self {
            source: source.into(),
            key,
            scope,
            identity: None,
            window: None,
            coverage: None,
            body: ObservationBody::CounterSet(Box::new(counters)),
        };
        if !observation.is_valid_sample() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(observation)
    }

    pub fn database(source: impl Into<SourceId>, body: ObservationBody) -> Self {
        Self::new(source, MeasurementScope::Database, body)
    }

    pub fn server(source: impl Into<SourceId>, body: ObservationBody) -> Self {
        Self::new(source, MeasurementScope::Server, body)
    }

    pub fn with_scope(mut self, scope: MeasurementScope) -> Self {
        self.scope = scope;
        self
    }

    pub fn with_identity(mut self, identity: NativeIdentity) -> Self {
        self.identity = Some(identity);
        self
    }

    pub fn with_window(mut self, window: ObservationWindow) -> Self {
        self.window = Some(window);
        self
    }

    pub fn with_coverage(mut self, coverage: SourceOutcome) -> Self {
        self.coverage = Some(coverage);
        self
    }

    pub fn stream(&self) -> TelemetryStream {
        SnapshotDataset::Operational.stream()
    }

    /// Validates an operational sample row in [`TelemetryStream::OperationalSamples`] or a retained read.
    pub fn is_valid(&self) -> bool {
        self.is_valid_sample()
    }

    pub fn is_valid_sample(&self) -> bool {
        valid_key(&self.source)
            && valid_key(&self.key)
            && self.identity.as_ref().is_none_or(NativeIdentity::is_valid)
            && self
                .window
                .as_ref()
                .is_none_or(|w| crate::telemetry::ObservationBounds::new(&w.observed_from, &w.observed_until).is_some())
            && self.body.is_valid_sample()
            && match &self.body {
                ObservationBody::DeclaredSample(sample) => {
                    sample.coordinates() == (self.source.as_str(), self.key.as_str())
                        && self.scope == MeasurementScope::Database
                        && self.identity.is_none()
                        && self.window.is_none()
                        && self.coverage.is_none()
                }
                body => body.matches_sample_key(&self.key) && body.matches_sample_source(&self.source),
            }
    }
}

/// Payload of an [`Observation`]. Shared variants carry engine-free operational evidence; [`Self::Engine`] carries
/// records owned by one engine's `facts/<engine>.rs` catalog.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum ObservationBody {
    // Live / synthesized snapshot observations
    Space(SpaceUsage),
    Counter(OperationalCounter),
    Sequence(SequenceCapacity),
    LogFailure(LoggedFailure),
    IndexUsageScope(IndexUsageScope),
    Posture(Box<PostureSnapshot>),
    StatementWork(Box<StatementCounterSnapshot>),
    SourceAcquisition(RecordedSourceAcquisition),
    ProviderAcquisition(Box<RecordedProviderAcquisition>),

    // Portable captured operational sample rows
    OperationalSpace(OperationalSpace),
    CounterSample(NativeCounterSample),
    CounterSet(Box<NativeCounterSet>),
    CatalogCounters(Box<NativeCatalogCounters>),
    StatementCounters(Box<StatementCounterSample>),
    RuntimeDistribution(Box<StatementRuntimeDistribution>),
    DiagnosticRevision(Box<DiagnosticRevision>),
    DeclaredSample(DeclaredSample),

    // Engine-owned fact catalog
    Engine(EngineFact),
}

/// Native samples already typed by their owner declaration before entering the custody envelope.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(tag = "read", content = "sample", rename_all = "kebab-case")]
#[ts(export)]
pub enum DeclaredSample {
    SuspectPages(Box<culprit_mssql::suspect_pages::SuspectPageSample>),
}

impl DeclaredSample {
    fn coordinates(&self) -> (&str, &str) {
        match self {
            Self::SuspectPages(sample) => (sample.source.as_str(), &sample.key),
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::SuspectPages(sample) => culprit_mssql::suspect_pages::valid_sample(sample),
        }
    }
}

impl ObservationBody {
    pub fn space(&self) -> Option<&SpaceUsage> {
        match self {
            Self::Space(value) => Some(value),
            _ => None,
        }
    }

    pub fn counter(&self) -> Option<&OperationalCounter> {
        match self {
            Self::Counter(value) => Some(value),
            _ => None,
        }
    }

    pub fn sequence(&self) -> Option<&SequenceCapacity> {
        match self {
            Self::Sequence(value) => Some(value),
            _ => None,
        }
    }

    pub fn log_failure(&self) -> Option<&LoggedFailure> {
        match self {
            Self::LogFailure(value) => Some(value),
            _ => None,
        }
    }

    pub fn engine_fact(&self) -> Option<&EngineFact> {
        match self {
            Self::Engine(fact) => Some(fact),
            _ => None,
        }
    }

    pub fn engine_fact_mut(&mut self) -> Option<&mut EngineFact> {
        match self {
            Self::Engine(fact) => Some(fact),
            _ => None,
        }
    }

    pub(crate) fn default_sample_scope(&self) -> MeasurementScope {
        match self {
            Self::OperationalSpace(space) => match space.scope {
                FileScope::Database => MeasurementScope::Database,
                FileScope::Server => MeasurementScope::Server,
            },
            Self::CounterSample(sample) => sample.scope,
            Self::CounterSet(set) => set.scope,
            Self::Engine(fact) => fact.default_sample_scope(),
            _ => MeasurementScope::Database,
        }
    }

    pub fn is_valid_sample(&self) -> bool {
        let name = |value: &str| value.len() <= 2048;
        match self {
            Self::OperationalSpace(space) => space.is_valid(),
            Self::Sequence(sequence) => {
                name(&sequence.name)
                    && sequence.table.as_deref().is_none_or(name)
                    && [&sequence.current, &sequence.increment, &sequence.minimum, &sequence.maximum]
                        .into_iter()
                        .all(|value| value.len() <= 40 && value.parse::<i128>().is_ok())
            }
            Self::CounterSample(counter) => counter.is_valid(),
            Self::StatementCounters(counters) => counters.is_valid(),
            Self::RuntimeDistribution(obs) => obs.is_valid(),
            Self::DiagnosticRevision(revision) => revision.is_valid(),
            Self::DeclaredSample(sample) => sample.is_valid(),
            Self::CounterSet(counters) => {
                culprit_mssql::resources::counter_samples::counter_set_has_valid_payload(counters)
            }
            Self::CatalogCounters(counters) => counters.is_valid(),
            Self::Engine(fact) => fact.is_valid_sample(),
            Self::Space(_)
            | Self::Counter(_)
            | Self::LogFailure(_)
            | Self::IndexUsageScope(_)
            | Self::Posture(_)
            | Self::StatementWork(_)
            | Self::SourceAcquisition(_)
            | Self::ProviderAcquisition(_) => false,
        }
    }

    /// These samples use a provider-supplied key rather than a key derived from their payload.
    pub(crate) fn has_provider_sample_key(&self) -> bool {
        matches!(self, Self::OperationalSpace(_) | Self::Sequence(_) | Self::CounterSample(_))
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::Engine(fact) => return fact.matches_sample_key(key),
            Self::CounterSet(counters) => counters.key(),
            Self::CatalogCounters(counters) => counters.catalog.key(),
            Self::StatementCounters(counters) => counters.key(),
            Self::RuntimeDistribution(obs) => obs.key(),
            Self::DiagnosticRevision(revision) => Ok(revision.id.clone()),
            _ => return self.has_provider_sample_key(),
        };
        expected.is_ok_and(|expected| expected == key)
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Engine(fact) => fact.matches_sample_source(source),
            Self::CounterSet(sample) => {
                culprit_mssql::resources::counter_samples::counter_set_matches_source(sample, source)
            }
            Self::OperationalSpace(space) => space.matches_sample_source(source),
            Self::RuntimeDistribution(obs) => obs.distribution.source == source,
            _ => self.is_valid_sample(),
        }
    }

    pub(crate) fn redact_sample(&mut self, profile: &crate::Profile) {
        match self {
            Self::CatalogCounters(counters) => counters.catalog.redact(profile.grammar()),
            Self::Engine(fact) => fact.redact_sample(profile),
            _ => {}
        }
    }

    pub(crate) fn definition_fields(&self) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::CatalogCounters(value) => [
                value.catalog.definition.as_ref().map(|v| DefinitionReference {
                    kind: DefinitionContentKind::Definition,
                    pointer: "/record/data/body/data/catalog/definition/payload".into(),
                    payload: &v.payload,
                }),
                value.catalog.predicate.as_ref().map(|v| DefinitionReference {
                    kind: DefinitionContentKind::Expression,
                    pointer: "/record/data/body/data/catalog/predicate/payload".into(),
                    payload: &v.payload,
                }),
            ]
            .into_iter()
            .flatten()
            .collect(),
            Self::Engine(fact) => fact.definition_fields("/record/data/body/data/fact/data"),
            _ => Vec::new(),
        }
    }
}

fn set_portable_singleton(
    snapshot: &mut crate::SnapshotDraft,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&ObservationBody) -> bool,
    body: Option<ObservationBody>,
) {
    snapshot.observations.retain(|obs| !matches_variant(&obs.body));
    if let Some(body) = body {
        snapshot.observations.push(Observation::new(source, scope, body));
    }
}

fn take_portable_singleton<T>(
    snapshot: &mut crate::SnapshotDraft,
    matches_variant: impl Fn(&ObservationBody) -> bool,
    unwrap: impl FnOnce(ObservationBody) -> T,
) -> Option<T> {
    let idx = snapshot.observations.iter().position(|obs| matches_variant(&obs.body))?;
    Some(unwrap(snapshot.observations.remove(idx).body))
}

impl crate::SnapshotDraft {
    pub fn push_observation(&mut self, observation: Observation) {
        self.observations.push(observation);
    }

    pub fn spaces(&self) -> impl Iterator<Item = &SpaceUsage> {
        self.observations.iter().filter_map(|obs| obs.body.space())
    }

    pub fn spaces_mut(&mut self) -> impl Iterator<Item = &mut SpaceUsage> {
        self.observations.iter_mut().filter_map(|obs| match &mut obs.body {
            ObservationBody::Space(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_space(&mut self, space: SpaceUsage) {
        self.observations.push(Observation::from_space(space));
    }

    pub fn set_spaces(&mut self, spaces: Vec<SpaceUsage>) {
        self.clear_spaces();
        for space in spaces {
            self.push_space(space);
        }
    }

    pub fn clear_spaces(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::Space(_)));
    }

    pub fn counters(&self) -> impl Iterator<Item = &OperationalCounter> {
        self.observations.iter().filter_map(|obs| obs.body.counter())
    }

    pub fn counters_mut(&mut self) -> impl Iterator<Item = &mut OperationalCounter> {
        self.observations.iter_mut().filter_map(|obs| match &mut obs.body {
            ObservationBody::Counter(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_counter(&mut self, counter: OperationalCounter) {
        let scope = match counter.scope {
            FileScope::Database => MeasurementScope::Database,
            FileScope::Server => MeasurementScope::Server,
        };
        self.observations.push(Observation::new(crate::source_id::SIGNALS, scope, ObservationBody::Counter(counter)));
    }

    pub fn set_counters(&mut self, counters: Vec<OperationalCounter>) {
        self.clear_counters();
        for counter in counters {
            self.push_counter(counter);
        }
    }

    pub fn clear_counters(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::Counter(_)));
    }

    pub fn sequences(&self) -> impl Iterator<Item = &SequenceCapacity> {
        self.observations.iter().filter_map(|obs| obs.body.sequence())
    }

    pub fn sequences_mut(&mut self) -> impl Iterator<Item = &mut SequenceCapacity> {
        self.observations.iter_mut().filter_map(|obs| match &mut obs.body {
            ObservationBody::Sequence(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_sequence(&mut self, seq: SequenceCapacity) {
        self.observations.push(Observation::from_sequence(seq));
    }

    pub fn extend_sequences(&mut self, sequences: impl IntoIterator<Item = SequenceCapacity>) {
        for seq in sequences {
            self.push_sequence(seq);
        }
    }

    pub fn set_sequences(&mut self, sequences: Vec<SequenceCapacity>) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::Sequence(_)));
        self.extend_sequences(sequences);
    }

    pub fn log_failures(&self) -> impl Iterator<Item = &LoggedFailure> {
        self.observations.iter().filter_map(|obs| obs.body.log_failure())
    }

    pub fn log_failures_mut(&mut self) -> impl Iterator<Item = &mut LoggedFailure> {
        self.observations.iter_mut().filter_map(|obs| match &mut obs.body {
            ObservationBody::LogFailure(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_log_failure(&mut self, failure: LoggedFailure) {
        self.observations
            .push(Observation::database(crate::source_id::QUERY_LOG, ObservationBody::LogFailure(failure)));
    }

    pub fn set_log_failures(&mut self, failures: Vec<LoggedFailure>) {
        self.clear_log_failures();
        for failure in failures {
            self.push_log_failure(failure);
        }
    }

    pub fn clear_log_failures(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::LogFailure(_)));
    }

    pub fn index_usage_scope(&self) -> Option<IndexUsageScope> {
        self.observations.iter().find_map(|obs| match obs.body {
            ObservationBody::IndexUsageScope(scope) => Some(scope),
            _ => None,
        })
    }

    pub fn set_index_usage_scope(&mut self, scope: Option<IndexUsageScope>) {
        set_portable_singleton(
            self,
            crate::source_id::INDEXES,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::IndexUsageScope(_)),
            scope.map(ObservationBody::IndexUsageScope),
        );
    }

    pub fn posture(&self) -> Option<&PostureSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Posture(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn posture_mut(&mut self) -> Option<&mut PostureSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::Posture(v) => Some(v.as_mut()),
            _ => None,
        })
    }

    pub fn posture_or_insert_default(&mut self) -> &mut PostureSnapshot {
        if self.posture().is_none() {
            self.observations
                .push(Observation::database(crate::POSTURE_SOURCE, ObservationBody::Posture(Box::default())));
        }
        self.posture_mut().expect("posture inserted")
    }

    pub fn set_posture(&mut self, value: Option<Box<PostureSnapshot>>) {
        set_portable_singleton(
            self,
            crate::POSTURE_SOURCE,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::Posture(_)),
            value.map(ObservationBody::Posture),
        );
    }

    pub fn source_acquisitions(&self) -> impl Iterator<Item = &RecordedSourceAcquisition> {
        self.observations.iter().filter_map(|obs| match &obs.body {
            ObservationBody::SourceAcquisition(v) => Some(v),
            _ => None,
        })
    }

    pub fn source_acquisitions_vec(&self) -> Vec<RecordedSourceAcquisition> {
        self.source_acquisitions().cloned().collect()
    }

    pub fn push_source_acquisition(&mut self, value: RecordedSourceAcquisition) {
        self.observations.push(Observation::database(SOURCE_ACQUISITION, ObservationBody::SourceAcquisition(value)));
    }

    pub fn append_source_acquisition(&mut self, original: Box<crate::CapturedSourceAcquisition>) -> Result<()> {
        let mut list = self.source_acquisitions_vec();
        crate::append_source_acquisition(&mut list, original)?;
        self.set_source_acquisitions(list);
        Ok(())
    }

    pub fn set_source_acquisitions(&mut self, values: Vec<RecordedSourceAcquisition>) {
        self.clear_source_acquisitions();
        for value in values {
            self.push_source_acquisition(value);
        }
    }

    pub fn clear_source_acquisitions(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::SourceAcquisition(_)));
    }

    pub fn provider_acquisition(&self) -> Option<&RecordedProviderAcquisition> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::ProviderAcquisition(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn set_provider_acquisition(&mut self, value: Option<Box<RecordedProviderAcquisition>>) {
        set_portable_singleton(
            self,
            PROVIDER_ACQUISITION,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::ProviderAcquisition(_)),
            value.map(ObservationBody::ProviderAcquisition),
        );
    }

    pub fn statement_work(&self) -> Option<&StatementCounterSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::StatementWork(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn statement_work_mut(&mut self) -> Option<&mut StatementCounterSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::StatementWork(v) => Some(v.as_mut()),
            _ => None,
        })
    }

    pub fn take_statement_work(&mut self) -> Option<Box<StatementCounterSnapshot>> {
        take_portable_singleton(
            self,
            |b| matches!(b, ObservationBody::StatementWork(_)),
            |b| match b {
                ObservationBody::StatementWork(v) => v,
                _ => unreachable!(),
            },
        )
    }

    pub fn set_statement_work(&mut self, value: Option<Box<StatementCounterSnapshot>>) {
        let source = value.as_ref().map_or(crate::source_id::WORKLOAD, |v| v.source.as_str()).to_owned();
        set_portable_singleton(
            self,
            &source,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::StatementWork(_)),
            value.map(ObservationBody::StatementWork),
        );
    }
}
