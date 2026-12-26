//! Single typed observation envelope carried on [`crate::SnapshotDraft::observations`], [`crate::telemetry::TelemetryRecord::Operational`],
//! and [`crate::telemetry::CapturedOperationalRead`].
//!
//! Portable observations use engine-free [`ObservationBody`] variants (`Space`, `Counter`, `Sequence`, `Posture`, …)
//! so shared checks, views, synthesis, and UI never name an engine. Engine-specific records sit inside
//! [`ObservationBody::Engine`] ([`crate::facts::EngineFact`]), which only `<engine>` modules may open.
//! Samples produced by an owner-declared read retain their typed witness in [`ObservationBody::DeclaredSample`].

#[cfg(test)]
export_bindings!(Observation, ObservationBody, DeclaredSample,);

use culprit_protocol::StatementObservation;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::facts::EngineFact;
use crate::telemetry::{DiagnosticRevision, SnapshotDataset, StatementCounterSnapshot};
use crate::{ProviderAcquisitionSummary, RecordedSourceAcquisition};
use culprit_model::catalog::IndexUsageScope;
use culprit_model::resources::SpaceUsage;
use culprit_model::resources::{OperationalCounter, SequenceCapacity};
use culprit_model::workload::LoggedFailure;
use culprit_model::{
    MeasurementScope, coverage::SourceOutcome, error::Result, posture::PostureSnapshot, resources::FileScope,
};
use culprit_model::{
    catalog::NativeCatalogCounters,
    error_detail::CollectionStop,
    identity::NativeIdentity,
    native_counters::{NativeCounterSample, NativeCounterSet},
    workload::StatementRuntimeDistribution,
};
use culprit_protocol::{DefinitionContentKind, DefinitionReference, StatementCounterSample, TelemetryStream};

use culprit_model::ObservationWindow;
use culprit_protocol::ObservedSourceId as SourceId;

pub(crate) const SOURCE_ACQUISITION: &str = "source-acquisition";
pub(crate) const PROVIDER_ACQUISITION: &str = "provider-acquisition";

/// One source-qualified observation recorded in [`crate::SnapshotDraft::observations`],
/// [`crate::telemetry::TelemetryRecord::Operational`], and [`crate::telemetry::CapturedOperationalRead`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(validate = Self::validate_owner)]
pub struct Observation {
    #[ts(as = "culprit_model::SourceId")]
    pub source: SourceId,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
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

impl StatementObservation for Observation {
    fn counted_statements(&self) -> Option<culprit_protocol::CountedStatements<'_>> {
        use culprit_protocol::{CountedStatements, ShownStatements, StatementPoint, StatementPopulation};
        let observed = self.observed_sample();
        match &self.body {
            ObservationBody::StatementCounters(sample) => {
                StatementPoint::bind(observed, sample).map(|point| CountedStatements::Listed(vec![point]))
            }
            ObservationBody::StatementCounterBlock(block) => block.points(observed).map(CountedStatements::Listed),
            ObservationBody::StatementPopulation(all) => {
                let own = observed.is_plain_at(all.scope) && self.key == StatementPopulation::KEY;
                (own && all.is_valid()).then_some(CountedStatements::All(all))
            }
            ObservationBody::ShownStatements(shown) => {
                let own = observed.is_plain_at(shown.scope) && self.key == ShownStatements::KEY;
                (own && shown.is_valid()).then_some(CountedStatements::Shown(shown))
            }
            _ => None,
        }
    }
}

impl Observation {
    pub fn from_space(space: SpaceUsage) -> Self {
        let scope = match space.scope {
            FileScope::Database => MeasurementScope::Database,
            FileScope::Server => MeasurementScope::Server,
        };
        let src = match space.kind {
            culprit_model::FileKind::Log => crate::source_id::LOG_CAPACITY,
            culprit_model::FileKind::Temp => crate::source_id::TEMP_CAPACITY,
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

    pub(crate) fn is_snapshot_envelope(&self, source: &str, scope: MeasurementScope) -> bool {
        self.source == source && self.scope == scope && self.key.is_empty() && self.observed_sample().is_plain()
    }

    pub fn sample(source: impl Into<SourceId>, key: impl Into<String>, body: ObservationBody) -> Self {
        let scope = body.sample_scope();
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
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn declared_sample(sample: DeclaredSample) -> Self {
        let (source, key) = sample.coordinates();
        Self::sample(source.to_owned(), key.to_owned(), ObservationBody::DeclaredSample(sample))
    }

    /// Borrow a plain keyed counter sample. Additional acquisition coordinates describe a different envelope.
    pub(crate) fn plain_counter_sample(&self, source: &str) -> Option<&NativeCounterSet> {
        let ObservationBody::CounterSet(point) = &self.body else { return None };
        (self.source == source && self.observed_sample().is_plain_at(point.scope) && self.key == point.key().ok()?)
            .then_some(point)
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

    pub(crate) fn observed_sample(&self) -> culprit_protocol::ObservedSample<'_> {
        culprit_protocol::ObservedSample {
            source: &self.source,
            key: &self.key,
            scope: self.scope,
            coverage: self.coverage.as_ref(),
            identity: self.identity.as_ref(),
            window: self.window.as_ref(),
        }
    }

    fn validate_owner(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        if let ObservationBody::CounterSet(counters) = &self.body
            && let Some(owner) = <dyn crate::NativeSamples>::claimed_counter_set_owner(counters, &self.source)?
        {
            visitor.claim(&owner)?;
        }
        Ok(())
    }

    pub fn is_valid_sample(&self) -> bool {
        let sample = self.observed_sample();
        match &self.body {
            ObservationBody::StatementCounters(_)
            | ObservationBody::StatementCounterBlock(_)
            | ObservationBody::StatementPopulation(_)
            | ObservationBody::ShownStatements(_) => self.counted_statements().is_some(),
            ObservationBody::Engine(fact) => fact.sample_payload().is_some_and(|owner| sample.matches_payload(owner)),
            ObservationBody::DeclaredSample(point) => {
                sample.is_plain_at(MeasurementScope::Database)
                    && point.is_valid()
                    && point.coordinates() == (self.source.as_str(), self.key.as_str())
            }
            body => sample.is_valid() && self.scope == body.sample_scope() && body.accepts_portable_sample(&sample),
        }
    }

    pub(crate) fn is_valid_sample_for(
        &self,
        engine: &culprit_model::EngineId,
        samples: &dyn crate::NativeSamples,
    ) -> bool {
        // The owner walk includes the registered counter-set claim as well as nested native facts.
        if culprit_model::OwnerVisitor::walk(self, &mut |owner| owner == engine).is_err() {
            return false;
        }
        match &self.body {
            ObservationBody::Engine(fact) if fact.engine() != *engine => false,
            ObservationBody::OperationalSpace(_) if !samples.accepts_space() => false,
            // Every other body is checked by its own rule, which names them all.
            _ => self.is_valid_sample(),
        }
    }
}

/// Payload of an [`Observation`]. Shared variants carry engine-free operational evidence; [`Self::Engine`] carries
/// records owned by one engine's `facts/<engine>.rs` catalog.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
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
    ProviderAcquisition(Box<ProviderAcquisitionSummary>),

    // Portable captured operational sample rows
    OperationalSpace(culprit_mssql::resources::space::OperationalSpace),
    CounterSample(NativeCounterSample),
    CounterSet(Box<NativeCounterSet>),
    CatalogCounters(Box<NativeCatalogCounters>),
    StatementCounters(Box<StatementCounterSample>),
    /// Many statements of the same read.
    StatementCounterBlock(Box<culprit_protocol::StatementCounterBlock>),
    /// How many statements the server had, if the read lists only some of them.
    StatementPopulation(Box<culprit_protocol::StatementPopulation>),
    /// The SQL of the statements that lead the read, if a session has shown it.
    ShownStatements(Box<culprit_protocol::ShownStatements>),
    RuntimeDistribution(Box<StatementRuntimeDistribution>),
    DiagnosticRevision(Box<DiagnosticRevision>),
    DeclaredSample(DeclaredSample),

    // Engine-owned fact catalog
    Engine(EngineFact),
}

/// Native samples already typed by their owner declaration before entering the custody envelope.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "read", content = "sample", rename_all = "kebab-case")]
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

    fn sample_scope(&self) -> MeasurementScope {
        match self {
            Self::OperationalSpace(space) => match space.scope {
                FileScope::Database => MeasurementScope::Database,
                FileScope::Server => MeasurementScope::Server,
            },
            Self::CounterSample(sample) => sample.scope,
            Self::StatementCounters(sample) => sample.scope,
            Self::StatementCounterBlock(block) => block.scope(),
            Self::StatementPopulation(all) => all.scope,
            Self::ShownStatements(shown) => shown.scope,
            Self::CounterSet(set) => set.scope,
            Self::CatalogCounters(point) => point.counters.scope,
            Self::RuntimeDistribution(point) => point.scope,
            Self::Engine(fact) => fact.sample_payload().map_or(MeasurementScope::Unknown, |owner| owner.sample_scope()),
            Self::Sequence(_)
            | Self::DiagnosticRevision(_)
            | Self::DeclaredSample(_)
            | Self::Space(_)
            | Self::Counter(_)
            | Self::LogFailure(_)
            | Self::IndexUsageScope(_)
            | Self::Posture(_)
            | Self::StatementWork(_)
            | Self::SourceAcquisition(_)
            | Self::ProviderAcquisition(_) => MeasurementScope::Database,
        }
    }

    fn accepts_portable_sample(&self, sample: &culprit_protocol::ObservedSample<'_>) -> bool {
        let source = sample.source.as_str();
        let same_key = |key: Result<String>| key.is_ok_and(|value| value == sample.key);
        match self {
            Self::OperationalSpace(space) => space.is_valid() && space.matches_sample_source(source),
            Self::Sequence(sequence) => sequence.is_valid_sample(),
            Self::CounterSample(counter) => counter.is_valid(),
            Self::RuntimeDistribution(point) => point.distribution.source == source && same_key(point.key()),
            Self::DiagnosticRevision(revision) => revision.id == sample.key && revision.is_valid(),
            Self::CounterSet(counters) => <dyn crate::NativeSamples>::portable_counter_set_is_valid(counters, sample),
            Self::CatalogCounters(point) => point.is_valid() && same_key(point.catalog.key()),
            Self::StatementCounters(_)
            | Self::StatementCounterBlock(_)
            | Self::StatementPopulation(_)
            | Self::ShownStatements(_)
            | Self::Engine(_)
            | Self::DeclaredSample(_)
            | Self::Space(_)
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

    pub(crate) fn redact_sample(&mut self, profile: &culprit_model::Profile) {
        match self {
            Self::CatalogCounters(counters) => counters.catalog.redact(profile.grammar()),
            Self::Engine(fact) => fact.redact_sample(profile.grammar()),
            Self::ShownStatements(shown) => shown.redact(profile.grammar()),
            // The archive refuses these. They belong to a scan (`accepts_portable_sample`).
            Self::Space(_)
            | Self::Counter(_)
            | Self::LogFailure(_)
            | Self::IndexUsageScope(_)
            | Self::Posture(_)
            | Self::StatementWork(_)
            | Self::SourceAcquisition(_)
            | Self::ProviderAcquisition(_) => {}
            // Names, IDs, states, clocks and counts.
            Self::Sequence(_)
            | Self::OperationalSpace(_)
            | Self::CounterSample(_)
            | Self::CounterSet(_)
            | Self::StatementCounters(_)
            | Self::StatementCounterBlock(_)
            | Self::StatementPopulation(_)
            | Self::RuntimeDistribution(_)
            | Self::DiagnosticRevision(_)
            | Self::DeclaredSample(DeclaredSample::SuspectPages(_)) => {}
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
            Self::ShownStatements(shown) => {
                let fields = shown.definitions.iter().enumerate().map(|(at, definition)| DefinitionReference {
                    kind: DefinitionContentKind::Sql,
                    pointer: format!("/record/data/body/data/definitions/{at}/sql").into(),
                    payload: &definition.sql,
                });
                fields.collect()
            }
            // They name no definition. A new kind of row has to be judged here.
            Self::Space(_)
            | Self::Counter(_)
            | Self::Sequence(_)
            | Self::LogFailure(_)
            | Self::IndexUsageScope(_)
            | Self::Posture(_)
            | Self::StatementWork(_)
            | Self::SourceAcquisition(_)
            | Self::ProviderAcquisition(_)
            | Self::OperationalSpace(_)
            | Self::CounterSample(_)
            | Self::CounterSet(_)
            | Self::StatementCounters(_)
            | Self::StatementCounterBlock(_)
            | Self::StatementPopulation(_)
            | Self::RuntimeDistribution(_)
            | Self::DiagnosticRevision(_)
            | Self::DeclaredSample(_) => Vec::new(),
        }
    }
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

    pub fn source_acquisitions(&self) -> impl Iterator<Item = &RecordedSourceAcquisition> {
        self.observations.iter().filter_map(|obs| match &obs.body {
            ObservationBody::SourceAcquisition(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_source_acquisition(&mut self, value: RecordedSourceAcquisition) {
        self.observations.push(Observation::database(SOURCE_ACQUISITION, ObservationBody::SourceAcquisition(value)));
    }

    pub fn append_source_acquisition(&mut self, original: Box<crate::CapturedSourceAcquisition>) -> Result<()> {
        let next = RecordedSourceAcquisition::prepare_append(self.source_acquisitions(), original)?;
        if let Some(record) = next {
            self.push_source_acquisition(record);
        }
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
}

#[cfg(test)]
mod tests {
    use super::{Observation, ObservationBody, StatementObservation};
    use culprit_model::{MeasurementScope, NativeQueryIdentity, plan::DefinitionPayload, workload::StatementOrigin};
    use culprit_protocol::{CountedStatements, ShownStatements, query_definitions::QueryDefinition};

    #[test]
    fn saved_observations_require_explicit_scope_for_database_and_server_evidence() {
        for (fixture, expected) in [
            (include_str!("../../../fixtures/postgres-demo.json"), MeasurementScope::Database),
            (include_str!("../../../fixtures/clickhouse-demo.json"), MeasurementScope::Server),
        ] {
            let snapshot: crate::SnapshotDraft = serde_json::from_str(fixture).unwrap();
            let observation = snapshot.observations.iter().find(|row| row.scope == expected).unwrap();
            let mut saved = serde_json::to_value(observation).unwrap();
            assert_eq!(serde_json::from_value::<Observation>(saved.clone()).unwrap().scope, expected);
            saved.as_object_mut().unwrap().remove("scope");
            assert!(serde_json::from_value::<Observation>(saved).is_err());
        }
    }

    #[test]
    fn the_sql_of_a_read_counts_for_what_its_counters_count_for() {
        for (scope, other) in
            [(MeasurementScope::Database, MeasurementScope::Node), (MeasurementScope::Node, MeasurementScope::Database)]
        {
            let definition = QueryDefinition {
                id: "0".repeat(64),
                origin: StatementOrigin::Application,
                monitoring_template_id: None,
                identity: NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() },
                variant_family: None,
                context: Default::default(),
                context_available: false,
                source_text_bytes: None,
                sql: DefinitionPayload::from_redacted_text("SELECT 1".into()),
            };
            let shown = ShownStatements { scope, definitions: vec![definition] };
            let row =
                Observation::sample("statements", ShownStatements::KEY, ObservationBody::ShownStatements(shown.into()));
            assert_eq!(row.scope, scope);
            assert!(matches!(row.counted_statements(), Some(CountedStatements::Shown(_))));
            assert!(Observation { scope: other, ..row.clone() }.counted_statements().is_none());
            assert!(Observation { key: "all".into(), ..row }.counted_statements().is_none());
        }
    }
}
