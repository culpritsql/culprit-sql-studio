//! A single-engine host for tests that replay captured SQL Server observations.
//! Its scope and its rows contain SQL Server facts directly, with no union or other engine.
mod record;
pub mod scan;

use super::activity::ActivitySource;
use crate::dataset::MssqlDataset;
use crate::{
    activity::{MssqlActivityPoint, locks::MssqlActivityLock, session_context::MssqlSessionContext},
    facts::snapshot::FactIn,
};
use culprit_model::{
    EngineAccess, EngineOwners, Result, SourceContinuity, SourceState, StateSourceCoverage,
    error_detail::DeliveryProblem,
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    ActivitySnapshotDescription, CapturedRange, CollectionTarget, DatasetFields, DiagnosticCaptureRef,
    NativeReadContext, ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription, TelemetryRange,
    TelemetryStream,
    activity::{ActivityBlockingFocusResult, ActivityFocusSource, ActivityFrameSource, OriginalActivity},
    capture_digest,
    captured_snapshot::{
        CapturedPopulation, CapturedSource, CapturedStreamRows, HeaderSource, OperationalSource,
        history::{HistoryScope, HistorySource},
    },
    own_followups::AnswersQuestion,
    own_rows::{
        BareRead, HostRow, HostSource, Lends, LendsMut, OperationalCapture, OperationalWindowSource, RowSource,
        SharedBody, StoredRow, operational_capture,
    },
    query_definitions::DefinitionSource,
    redact::{ReadNames, ShareRead},
    saved_report::{Kept, OwnCompanions, OwnRead, ReadBody, ReadRow},
    source_observation::{CollectionSource, ReadSays, StateRead},
};
use record::Record;
use serde::{Deserialize, Serialize};

pub type Fact = FactIn<Row>;
pub type Read<'a> = OwnRead<'a, Fact, Source>;
pub type Companions<'a> = OwnCompanions<'a, Fact, Source, MssqlActivityPoint>;

pub fn admitted<'a>() -> Companions<'a> {
    Companions::none().with_access(EngineAccess::admitted(super::engine()))
}

#[derive(Clone, PartialEq, Serialize, Deserialize, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct Source {
    pub name: String,
    pub context: NativeReadContext,
    pub snapshot: StateSnapshotDescription<DatasetFields<MssqlDataset>>,
    pub scope: Option<Box<Fact>>,
    pub activity: Option<ActivitySource>,
    history: Option<Box<culprit_protocol::QueryHistoryDescription>>,
}

impl Source {
    pub fn new(context: NativeReadContext, dataset: MssqlDataset, name: &str, records: u32) -> Self {
        let complete = !matches!(dataset, MssqlDataset::PageTaskHolders | MssqlDataset::PageWaitTargets);
        Self::snapshot(context, DatasetFields::Native(dataset), name, records, complete)
    }

    pub fn snapshot(
        context: NativeReadContext,
        dataset: DatasetFields<MssqlDataset>,
        name: &str,
        records: u32,
        complete: bool,
    ) -> Self {
        let snapshot = StateSnapshotDescription {
            dataset,
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            records,
            sources: vec![StateSourceCoverage::observed(name.into(), records, complete)],
        };
        Self { name: name.into(), context, snapshot, scope: None, activity: None, history: None }
    }

    pub fn query_definitions(context: NativeReadContext) -> Self {
        use culprit_model::TelemetryInterval;
        use culprit_protocol::{
            IntervalRecording, QueryHistoryDescription, QueryHistoryPopulationBinding, QueryIdGeneration,
        };
        let mut source = Self::snapshot(context, DatasetFields::StatementDefinitions, "query-definitions", 0, true);
        source.history = Some(Box::new(QueryHistoryDescription {
            interval: TelemetryInterval {
                native_id: "7".into(),
                from: "2020-01-01T06:00:00Z".into(),
                until: "2020-01-01T07:00:00Z".into(),
            },
            recording: IntervalRecording::Throughout,
            acquisition_owner: None,
            query_ids: QueryIdGeneration::InTarget,
            population_catalog: None,
            population_binding: QueryHistoryPopulationBinding::Unknown,
            unlisted: vec![],
            dimensions: Default::default(),
            native_properties: Default::default(),
            waits: None,
        }));
        source
    }

    pub fn scoped(mut self, fact: Fact) -> Self {
        self.scope = Some(Box::new(fact));
        self
    }

    pub fn row(&self, key: impl Into<String>, fact: Fact) -> Row {
        Row {
            source: ObservedSourceId::new(self.snapshot.sources[0].source.as_str()),
            key: key.into(),
            fact: Box::new(fact),
        }
    }

    pub fn read<'a>(&'a self, capture: &'a DiagnosticCaptureRef, rows: &'a [Row]) -> Read<'a> {
        Read {
            context: self.context.clone(),
            execution: None,
            description: Some(self),
            source: self.source_name(),
            capture,
            dataset: self.snapshot.dataset,
            continuity: self.continuity(),
            scope: self.scope.as_deref(),
            sources: self.snapshot.sources.iter().collect(),
            declared: &self.snapshot.sources,
            records: self.snapshot.records,
            rows: rows
                .iter()
                .map(|row| ReadRow { sample: row.sample(), body: ReadBody::Own(row.fact.as_ref()), receipt: None })
                .collect(),
            kept: Kept::Everything,
        }
    }
}

impl Lends<Fact> for Source {
    fn lend(&self) -> Option<&Fact> {
        self.scope.as_deref()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct Row {
    source: ObservedSourceId,
    key: String,
    fact: Box<Fact>,
}

impl StoredRow for Row {
    fn sample(&self) -> ObservedSample<'_> {
        use culprit_protocol::SamplePayload as _;
        ObservedSample::plain(&self.source, &self.key, self.fact.sample_scope())
    }
    fn is_valid(&self) -> bool {
        self.sample().matches_payload(self.fact.as_ref())
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        None
    }
}

impl HostRow for Row {
    type Session = MssqlSessionContext;
    type Lock = MssqlActivityLock;
    type Source = Source;
    fn rename(&mut self, key: String) {
        self.key = key;
    }
}

impl Lends<Fact> for Row {
    fn lend(&self) -> Option<&Fact> {
        Some(&self.fact)
    }
}
impl LendsMut<Fact> for Row {
    fn lend_mut(&mut self) -> Option<&mut Fact> {
        Some(&mut self.fact)
    }
}

impl CapturedSource for Source {
    type Record = Record;
    fn selected_streams(&self) -> Result<&[TelemetryStream]> {
        match &self.activity {
            Some(source) => source.selected_streams(),
            None if self.history.is_some() => Ok(&[TelemetryStream::QueryDefinitions]),
            None => Ok(&[TelemetryStream::OperationalSamples]),
        }
    }
    fn snapshot_population(&self) -> Result<CapturedStreamRows> {
        match &self.activity {
            Some(source) => source.snapshot_population(),
            None => Ok(CapturedStreamRows { stream: self.selected_streams()?[0], rows: self.snapshot.records }),
        }
    }
}

impl CollectionSource for Source {
    type Observation = StateSnapshotDescription<DatasetFields<MssqlDataset>>;
    fn observation(&self) -> &Self::Observation {
        &self.snapshot
    }
    fn source_name(&self) -> &str {
        &self.name
    }
    fn continuity(&self) -> &SourceContinuity {
        &SourceContinuity::Unverified
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.context.target, &self.context.partition)
    }
    fn partition_is_consistent(&self) -> bool {
        self.context.partition.is_valid_for(&self.context.target)
    }
}

impl HeaderSource for Source {
    type NativeDataset = MssqlDataset;
    fn operational_header(&self) -> Option<&StateSnapshotDescription<DatasetFields<MssqlDataset>>> {
        (self.activity.is_none() && self.history.is_none()).then_some(&self.snapshot)
    }
    fn state_read(&self) -> Option<StateRead<'_, DatasetFields<MssqlDataset>>> {
        let header = self.operational_header()?;
        Some(StateRead {
            dataset: &header.dataset,
            observed_from: &header.observed_from,
            observed_until: Some(&header.observed_until),
            hidden_start: None,
            says: if self.is_bare() { ReadSays::Nothing } else { ReadSays::More },
        })
    }
    fn operational_context(&self) -> Result<NativeReadContext> {
        self.read_context()
    }
    fn execution_context(&self) -> Option<&NativeReadContext> {
        None
    }
}

impl CapturedPopulation<Row> for Source {
    type Members<'a> = ();
    fn validate_population<'a>(
        &'a self,
        rows: impl IntoIterator<Item = &'a Row>,
        complete: bool,
    ) -> Result<Self::Members<'a>>
    where
        Row: 'a,
    {
        let mut keys = std::collections::BTreeSet::new();
        for row in rows {
            if !row.is_valid() || row.source.as_str() != self.source_name() || !keys.insert(&row.key) {
                return Err(DeliveryProblem::Integrity.error());
            }
        }
        if complete && keys.len() != self.snapshot.records as usize {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(())
    }
}

impl OperationalSource<Row> for Source {}

impl OperationalWindowSource for Source {
    fn opening_operational_window(&self) -> Option<(&CollectionTarget, &str)> {
        None
    }
    fn operational_capture(&self) -> Result<OperationalCapture<'_>> {
        operational_capture(self)
    }
}

impl RowSource<Row> for Source {
    fn is_bare(&self) -> bool {
        self.scope.is_none() && self.activity.is_none()
    }
    fn bare_read(&self) -> Option<BareRead<'_, MssqlDataset>> {
        self.is_bare().then(|| BareRead { dataset: self.snapshot.dataset, sources: vec![self.source_name()] })
    }
    fn read_context(&self) -> Result<NativeReadContext> {
        Ok(self.context.clone())
    }
}

impl HostSource for Source {
    type Row = Row;
    fn covers_request(&self) -> bool {
        self.scope.as_ref().is_none_or(|scope| scope.snapshot_scope_covers_request(&self.snapshot))
    }
    fn captured_range(&self) -> Result<CapturedRange> {
        Ok(CapturedRange { scope_id: capture_digest(self)?, range: TelemetryRange::Current })
    }
}

impl ActivityFocusSource for Source {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription> {
        self.activity.as_ref()?.activity_snapshot()
    }
    fn original_activity(&self) -> Option<OriginalActivity<'_>> {
        self.activity.as_ref()?.original_activity()
    }
}

impl ActivityFrameSource<MssqlActivityPoint> for Source {
    type NativeLock = MssqlActivityLock;
    fn accepts_activity_lock(&self, lock: &MssqlActivityLock) -> bool {
        self.activity.as_ref().is_some_and(|source| source.accepts_activity_lock(lock))
    }
    fn validate_activity_row(&self, row: &MssqlActivityPoint) -> Result<()> {
        self.activity.as_ref().ok_or_else(|| DeliveryProblem::Integrity.error())?.validate_activity_row(row)
    }
    fn focused_blocking(&self) -> Option<&ActivityBlockingFocusResult<MssqlActivityPoint>> {
        None
    }
    fn observed_blocking(&self) -> Option<&ActivityBlockingFocusResult<MssqlActivityPoint>> {
        None
    }
}

impl HistorySource for Source {
    fn history_scope(&self) -> Option<HistoryScope<'_>> {
        Some(HistoryScope {
            target: &self.context.target,
            partition: &self.context.partition,
            history: self.history.as_deref()?,
        })
    }
}

impl DefinitionSource for Source {
    fn scoped_definition(&self, domain: &'static str, identity: &impl Serialize) -> Result<String> {
        capture_digest(&(domain, self.target_partition(), identity))
    }
}

impl AnswersQuestion<MssqlQuestion> for Source {
    fn answered_read(&self, _: MssqlQuestion) -> Option<(&NativeReadContext, SourceState)> {
        None
    }
    fn was_asked(&self, _: MssqlQuestion) -> bool {
        false
    }
}

impl ShareRead for Source {
    fn names_mut(&mut self) -> Option<ReadNames<'_>> {
        None
    }
}

pub fn capture(id: &str) -> DiagnosticCaptureRef {
    use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
    DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: id.into(),
            revision: Some(CaptureRevision {
                outbox_id: "fixture".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        source_scope_id: digest(b"scope"),
        manifest_sha256: digest(id.as_bytes()).into(),
    }
}

impl culprit_protocol::saved_scan::SavedRow for Row {
    fn sample(&self) -> ObservedSample<'_> {
        StoredRow::sample(self)
    }
    fn counters(&self) -> Option<&culprit_model::native_counters::NativeCounterSet> {
        None
    }
    fn sequence(&self) -> Option<&culprit_model::resources::SequenceCapacity> {
        None
    }
}

pub fn compared_with<'a>(baseline: Read<'a>) -> Companions<'a> {
    let mut companions = admitted();
    companions.baseline = Some(culprit_protocol::saved_report::SavedBaseline::deferred(move || Ok(baseline.clone())));
    companions
}

pub fn receipt(
    owner: &DiagnosticCaptureRef,
    native_key: culprit_protocol::NativeRecordIdentity,
    ordinal: u32,
) -> culprit_protocol::DiagnosticEvidenceRef {
    use culprit_protocol::{DiagnosticEvidenceRef, REPRESENTATION_VERSION, batch_id};
    let stream = native_key.stream();
    DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: owner.capture.clone(),
        batch_id: batch_id(&owner.capture.observation_id, stream).unwrap(),
        manifest_sha256: owner.manifest_sha256.clone(),
        source_scope_id: owner.source_scope_id.clone(),
        stream,
        record_id: capture_digest(&(owner, ordinal)).unwrap().into(),
        payload_sha256: capture_digest(&native_key).unwrap().into(),
        native_key,
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: ordinal,
    }
}
