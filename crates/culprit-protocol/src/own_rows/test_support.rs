//! A saved capture and a row of it, for the tests of an engine's rule. The host has its own.

use super::{BareRead, OperationalCapture, OperationalWindowSource, RowSource, SharedBody, StoredRow};
use crate::{
    ActivitySnapshotDescription, CaptureExport, CollectionTarget, DatasetFields, ExportedRecord, NativeReadContext,
    NativeRecordIdentity, ObservedSample, ObservedSourceId, RetainedRecord, SourcePartition, StateSnapshotDescription,
    TelemetryStream,
    activity::{ActivityFocusSource, OriginalActivity, RequestSession},
    captured_snapshot::{CapturedPopulation, CapturedSource, CapturedStreamRows, HeaderSource, OperationalSource},
    redact::ShareRows,
    source_observation::{CollectionSource, ReadSays, StateRead},
};
use culprit_model::{
    CaptureIdentity, Engine, EngineId, EngineOwners, MeasurementScope, NativeIdentity, OwnerVisitor, OwnerWalkResult,
    Result, SourceContinuity, SourceOutcome,
};
use serde::{Serialize, Serializer};
use std::{convert::Infallible, marker::PhantomData};

/// A capture that carries no sessions.
impl RequestSession for Infallible {
    fn profile_for_engine(_: &EngineId) -> Option<&'static culprit_model::Profile> {
        None
    }
    fn waits_between_statements(_: &EngineId) -> bool {
        false
    }
    fn reads_one_as_a_chain(_: &EngineId) -> bool {
        false
    }
}

/// What a read recorded about itself.
#[derive(Clone)]
pub struct SavedRead<D> {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: String,
    pub snapshot: StateSnapshotDescription<DatasetFields<D>>,
    pub continuity: SourceContinuity,
    /// Whether it recorded nothing but its snapshot.
    pub bare: bool,
}

/// A row with a fact of the engine, and what its envelope says beside it.
#[derive(Clone)]
pub struct SavedRow {
    pub source: ObservedSourceId,
    pub key: String,
    pub scope: MeasurementScope,
    pub identity: Option<NativeIdentity>,
}

impl StoredRow for SavedRow {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample {
            identity: self.identity.as_ref(),
            ..ObservedSample::plain(&self.source, &self.key, self.scope)
        }
    }
    fn is_valid(&self) -> bool {
        self.sample().is_valid()
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        None
    }
}

impl<D> OperationalWindowSource for SavedRead<D>
where
    D: Clone + PartialEq + 'static,
{
    fn opening_operational_window(&self) -> Option<(&CollectionTarget, &str)> {
        None
    }
    fn operational_capture(&self) -> Result<OperationalCapture<'_>> {
        super::operational_capture::<Infallible>(self)
    }
}

impl<D, Row> RowSource<Row> for SavedRead<D>
where
    D: Clone + PartialEq + 'static,
{
    fn is_bare(&self) -> bool {
        self.bare
    }
    fn bare_read(&self) -> Option<BareRead<'_, D>> {
        let sources = self.snapshot.sources.iter().map(|coverage| coverage.source.as_str()).collect();
        self.bare.then_some(BareRead { dataset: self.snapshot.dataset.clone(), sources })
    }
    fn read_context(&self) -> Result<NativeReadContext> {
        Ok(self.snapshot.read_context(&self.target, &self.partition, None))
    }
}

impl<D> CollectionSource for SavedRead<D> {
    type Observation = StateSnapshotDescription<DatasetFields<D>>;
    fn observation(&self) -> &Self::Observation {
        &self.snapshot
    }
    fn source_name(&self) -> &str {
        &self.source
    }
    fn continuity(&self) -> &SourceContinuity {
        &self.continuity
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }
    fn partition_is_consistent(&self) -> bool {
        true
    }
}

/// It followed nobody.
impl<D> ActivityFocusSource for SavedRead<D> {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription> {
        None
    }
    fn original_activity(&self) -> Option<OriginalActivity<'_>> {
        None
    }
}

impl<D: Clone + PartialEq + 'static, Row> OperationalSource<Row> for SavedRead<D> {}

impl<D: 'static> HeaderSource for SavedRead<D> {
    type NativeDataset = D;
    fn operational_header(&self) -> Option<&StateSnapshotDescription<DatasetFields<D>>> {
        Some(&self.snapshot)
    }
    fn state_read(&self) -> Option<StateRead<'_, DatasetFields<D>>> {
        Some(StateRead {
            dataset: &self.snapshot.dataset,
            observed_from: &self.snapshot.observed_from,
            observed_until: Some(&self.snapshot.observed_until),
            hidden_start: None,
            says: if self.bare { ReadSays::Nothing } else { ReadSays::More },
        })
    }
    fn operational_context(&self) -> Result<NativeReadContext> {
        Ok(self.snapshot.read_context(&self.target, &self.partition, None))
    }
    fn execution_context(&self) -> Option<&NativeReadContext> {
        None
    }
}

impl<D: Clone + PartialEq, Row> CapturedPopulation<Row> for SavedRead<D> {
    type Members<'a>
        = ()
    where
        Self: 'a,
        Row: 'a;

    fn validate_population<'a>(&'a self, _: impl IntoIterator<Item = &'a Row>, _: bool) -> Result<()>
    where
        Row: 'a,
    {
        Ok(())
    }
}

impl<D: Clone + PartialEq> CapturedSource for SavedRead<D> {
    type Record = NeverExported<D>;
    fn selected_streams(&self) -> Result<&[TelemetryStream]> {
        Ok(&[TelemetryStream::OperationalSamples])
    }
    fn snapshot_population(&self) -> Result<CapturedStreamRows> {
        Ok(CapturedStreamRows { stream: TelemetryStream::OperationalSamples, rows: self.snapshot.records })
    }
}

impl<D> Serialize for SavedRead<D> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.target.serialize(serializer)
    }
}

impl<D> EngineOwners<EngineId> for SavedRead<D> {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        self.target.visit_engine_owners(visitor)
    }
}

/// An engine judges a row before anything exports it, so this one can't exist.
#[derive(Clone, PartialEq)]
pub struct NeverExported<D>(Infallible, PhantomData<D>);

impl<D> Serialize for NeverExported<D> {
    fn serialize<S: Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
        match self.0 {}
    }
}

impl<D> EngineOwners<EngineId> for NeverExported<D> {
    fn visit_engine_owners(&self, _: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        match self.0 {}
    }
}

impl<D> CaptureExport for NeverExported<D> {
    type Source = SavedRead<D>;
    fn export(_: &SavedRead<D>, _: &CaptureIdentity, record: Self) -> Result<ExportedRecord<Self>> {
        match record.0 {}
    }
    fn export_in(_: &SavedRead<D>, _: &CaptureIdentity, record: Self, _: Engine) -> Result<ExportedRecord<Self>> {
        match record.0 {}
    }
}

impl<D: Clone + PartialEq> RetainedRecord for NeverExported<D> {
    fn receipt_scope_id(source: &SavedRead<D>) -> Result<String> {
        Ok(source.source.clone())
    }
    fn declared_population(source: &SavedRead<D>) -> Option<CapturedStreamRows> {
        source.snapshot_population().ok()
    }
    fn source_owner(source: &SavedRead<D>) -> EngineId {
        source.target.engine()
    }
    fn stream(&self) -> TelemetryStream {
        match self.0 {}
    }
    fn native_identity(&self) -> NativeRecordIdentity {
        match self.0 {}
    }
    fn is_valid(&self) -> bool {
        match self.0 {}
    }
    fn measurement_references_resolved(&self) -> Option<bool> {
        match self.0 {}
    }
    fn validate_retained(&self, _: &SavedRead<D>) -> Result<()> {
        match self.0 {}
    }
}

/// A host without rows of its own.
pub struct NoRows;

impl ShareRows for NoRows {
    type Row = Infallible;
    fn observation(&mut self, row: &mut Infallible) {
        match *row {}
    }
    fn outcome(&mut self, _: &mut SourceOutcome) {}
}
