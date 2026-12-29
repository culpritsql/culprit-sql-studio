//! One read of the sessions of a server, for the rules that look for a request or its owner in it.
use crate::{
    activity::{MssqlActivityPoint, locks::MssqlActivityLock},
    request_work::page_waits::{NativePageWait, focus::PageCapture},
    test_support::page_waits::{reference, request},
};
use culprit_model::{
    CaptureIdentity, CaptureRevision, Engine, EngineId, EngineOwners, MeasurementScope, NativeActivityIdentity,
    OwnerVisitor, OwnerWalkResult, Result, SourceContinuity, coverage::StateSourceCoverage, plan::digest,
};
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, CaptureExport, CollectionTarget, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, EXPORT_FORMAT_VERSION, ExportedRecord, NativeReadContext, NativeRecordIdentity,
    REPRESENTATION_VERSION, RetainedRecord, SourcePartition, TelemetryStream,
    activity::{
        ACTIVITY_SESSIONS_SOURCE, ActivityBlockingFocusResult, ActivityFocusSource, ActivityFrameEvidence,
        ActivityFrameRow, ActivityFrameSource, OriginalActivity,
    },
    batch_id,
    captured_snapshot::{CapturedSource, CapturedStreamRows},
    source_observation::CollectionSource,
};
use serde::{Deserialize, Serialize};

/// The description of the read, as a collector records it beside its rows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ActivitySource {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub snapshot: ActivitySnapshotDescription,
    pub continuity: SourceContinuity,
    /// The poll that a read of the pages was made for.
    pub paired_with: Option<DiagnosticCaptureRef>,
}

impl ActivitySource {
    /// A complete read of this many rows at this moment, by the reader of `context`.
    pub fn read(context: &NativeReadContext, at: &str, rows: usize) -> Self {
        Self {
            target: context.target.clone(),
            partition: context.partition.clone(),
            snapshot: ActivitySnapshotDescription {
                epoch: context.partition.native_epoch().map(str::to_owned),
                database_writable: context.database_writable,
                observed_from: at.into(),
                observed_until: at.into(),
                at: at.into(),
                scope: MeasurementScope::Database,
                population: ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
                native_rows: rows as u32,
                counted: Default::default(),
                observations: rows as u32,
                coverage: StateSourceCoverage::collected(ACTIVITY_SESSIONS_SOURCE.into(), rows as u32),
            },
            continuity: SourceContinuity::Unverified,
            paired_with: None,
        }
    }
}

/// The same description stands for a read of the pages in the server's memory. It has the page of [`reference`].
impl PageCapture<MssqlActivityPoint> for ActivitySource {
    fn contains_page(&self, _: &NativePageWait, receipt: &DiagnosticEvidenceRef) -> bool {
        receipt.source_scope_id == reference(receipt.native_key.clone(), 0).source_scope_id
    }
    fn activity_receipt(&self) -> Option<&DiagnosticCaptureRef> {
        self.paired_with.as_ref()
    }
    fn observed_role(&self) -> Result<Option<bool>> {
        Ok(self.snapshot.database_writable)
    }
}

impl CollectionSource for ActivitySource {
    type Observation = ActivitySnapshotDescription;
    fn observation(&self) -> &Self::Observation {
        &self.snapshot
    }
    fn source_name(&self) -> &str {
        ACTIVITY_SESSIONS_SOURCE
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

impl ActivityFocusSource for ActivitySource {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription> {
        Some(&self.snapshot)
    }
    fn original_activity(&self) -> Option<OriginalActivity<'_>> {
        Some(OriginalActivity {
            source: ACTIVITY_SESSIONS_SOURCE,
            scope_id: digest(b"scope"),
            snapshot: &self.snapshot,
        })
    }
}

impl ActivityFrameSource<MssqlActivityPoint> for ActivitySource {
    type NativeLock = MssqlActivityLock;
    fn accepts_activity_lock(&self, _: &MssqlActivityLock) -> bool {
        true
    }
    fn validate_activity_row(&self, _: &MssqlActivityPoint) -> Result<()> {
        Ok(())
    }
    fn focused_blocking(&self) -> Option<&ActivityBlockingFocusResult<MssqlActivityPoint>> {
        None
    }
    fn observed_blocking(&self) -> Option<&ActivityBlockingFocusResult<MssqlActivityPoint>> {
        None
    }
}

impl CapturedSource for ActivitySource {
    type Record = ActivityRecord;
    fn selected_streams(&self) -> Result<&[TelemetryStream]> {
        Ok(&[TelemetryStream::ActivityObservations])
    }
    fn snapshot_population(&self) -> Result<CapturedStreamRows> {
        Ok(CapturedStreamRows { stream: TelemetryStream::ActivityObservations, rows: self.snapshot.observations })
    }
}

/// One session or request as it was recorded.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ActivityRecord(MssqlActivityPoint);

/// A saved record keeps the host's lock. This one is only saved in tests, so it names its owner itself.
impl EngineOwners<EngineId> for ActivityRecord {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.claim(&crate::ID)
    }
}

impl From<MssqlActivityPoint> for ActivityRecord {
    fn from(point: MssqlActivityPoint) -> Self {
        Self(point)
    }
}

impl CaptureExport for ActivityRecord {
    type Source = ActivitySource;
    fn export(_: &ActivitySource, capture: &CaptureIdentity, record: Self) -> Result<ExportedRecord<Self>> {
        Ok(ExportedRecord {
            format_version: EXPORT_FORMAT_VERSION,
            representation_version: REPRESENTATION_VERSION,
            capture: capture.clone(),
            batch_id: batch_id(&capture.observation_id, record.stream())?,
            record_id: Some(digest(&serde_json::to_vec(&record.0.key).unwrap()).into()),
            record,
        })
    }
    fn export_in(
        source: &ActivitySource,
        capture: &CaptureIdentity,
        record: Self,
        _: Engine,
    ) -> Result<ExportedRecord<Self>> {
        Self::export(source, capture, record)
    }
}

impl RetainedRecord for ActivityRecord {
    fn receipt_scope_id(_: &ActivitySource) -> Result<String> {
        Ok(digest(b"scope"))
    }
    fn declared_population(source: &ActivitySource) -> Option<CapturedStreamRows> {
        source.snapshot_population().ok()
    }
    fn source_owner(_: &ActivitySource) -> EngineId {
        crate::ID
    }
    fn stream(&self) -> TelemetryStream {
        TelemetryStream::ActivityObservations
    }
    fn native_identity(&self) -> NativeRecordIdentity {
        NativeRecordIdentity::Activity(self.0.key.clone())
    }
    fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
    fn measurement_references_resolved(&self) -> Option<bool> {
        None
    }
    fn validate_retained(&self, _: &ActivitySource) -> Result<()> {
        Ok(())
    }
}

/// A session that runs no request and still holds this transaction open.
pub fn idle(session: &str, transaction: &str) -> MssqlActivityPoint {
    let mut point = request(session);
    point.key.transaction = Some(transaction.into());
    (point.key.request, point.request_counters, point.elapsed_ms) = (None, None, None);
    (point.idle, point.state, point.command) = (true, "sleeping".into(), None);
    point.open_transactions = Some(1);
    point
}

/// The identity of a request's session, for an owner or a transaction that names it.
pub fn session(id: &str) -> NativeActivityIdentity {
    request(id).key.session
}

/// One receipt for each row of the read.
pub fn receipts(source: &ActivitySource, rows: &[MssqlActivityPoint]) -> Vec<DiagnosticEvidenceRef> {
    let revision = CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "1".into() };
    let capture = CaptureIdentity { observation_id: "activity".into(), revision: Some(revision) };
    let receipt = |(row, ordinal): (&MssqlActivityPoint, u32)| {
        let record = ActivityRecord::export(source, &capture, row.clone().into()).unwrap();
        DiagnosticEvidenceRef::from_export(source, &digest(b"manifest"), &record, ordinal).unwrap()
    };
    rows.iter().zip(0..).map(receipt).collect()
}

/// The recorded read with its rows bound to these receipts, and whether all of them came back.
pub fn frame<'a>(
    source: &'a ActivitySource,
    rows: &'a [MssqlActivityPoint],
    receipts: &'a [DiagnosticEvidenceRef],
    complete: bool,
) -> ActivityFrameEvidence<'a, MssqlActivityPoint, ActivitySource> {
    let bind = |(observation, reference)| ActivityFrameRow { observation, reference: Some(reference) };
    let rows: Vec<_> = rows.iter().zip(receipts).map(bind).collect();
    ActivityFrameEvidence::new(source, &rows, complete).unwrap()
}
