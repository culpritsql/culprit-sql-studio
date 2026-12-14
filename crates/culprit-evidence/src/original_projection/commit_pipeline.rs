//! A commit wait has one activity receipt and a bounded set of operational or
//! replication snapshots. Keep the stream declarations and native ordinals of each.
use super::{
    OriginalProjection, SelectedOriginals, invalid,
    references::ReferencedRows,
    state::{CapturedRows, SnapshotEnvelope, SnapshotRow},
};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef, ReplaySource, RetainedRecord, SnapshotStreams, TelemetryStream,
    captured_snapshot::CapturedPopulation, source_observation::CollectionSource,
};

pub struct CommitEvidence<'a, Row: RetainedRecord, Operation, Replica> {
    primary: &'a OriginalProjection<'a, Row>,
    snapshots: Vec<CommitSnapshot<'a, Row, Operation, Replica>>,
}

pub struct CommitSnapshot<'a, Row: RetainedRecord, Operation, Replica> {
    pub original: &'a OriginalProjection<'a, Row>,
    pub rows: SnapshotRows<'a, Operation, Replica>,
}

pub enum SnapshotRows<'a, Operation, Replica> {
    Operational(Vec<(DiagnosticEvidenceRef, &'a Operation)>),
    Replication(ReferencedRows<'a, Replica>),
}

impl<'a, Row, Operation, Replica> CommitEvidence<'a, Row, Operation, Replica>
where
    Row: RetainedRecord,
    Row::Source: SnapshotEnvelope + CapturedPopulation<Operation, Record = Row> + CollectionSource + ReplaySource,
    Operation: SnapshotRow<Row>,
    Replica: SnapshotRow<Row>,
{
    pub fn select(originals: &[&'a OriginalProjection<'a, Row>], primary: &DiagnosticEvidenceRef) -> Result<Self> {
        if !primary.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let mut activity = None;
        let mut selected = Vec::new();
        for &original in originals {
            if primary.belongs_to(original.original()) {
                activity = Some(original);
            } else if !original.source().snapshot().is_some_and(|snapshot| {
                matches!(
                    snapshot.dataset.snapshot_streams().first(),
                    Some(TelemetryStream::OperationalSamples | TelemetryStream::ReplicationSamples)
                )
            }) {
                continue;
            }
            if selected.len() == culprit_protocol::MAX_SYNTHESIS_CAPTURES {
                return Err(locate_error!(invalid()));
            }
            selected.push(original);
        }
        let primary = activity.ok_or_else(|| locate_error!(invalid()))?;
        SelectedOriginals::check(&selected)?;
        let snapshots = selected
            .into_iter()
            .filter(|original| primary.original() != original.original())
            .map(CommitSnapshot::bind)
            .collect::<Result<_>>()?;
        Ok(Self { primary, snapshots })
    }

    /// The activity owner verifies the whole frame before resolving the requested receipt.
    pub fn primary(&self) -> &'a OriginalProjection<'a, Row> {
        self.primary
    }

    pub fn snapshots(&self) -> &[CommitSnapshot<'a, Row, Operation, Replica>] {
        &self.snapshots
    }
}

impl<'a, Row, Operation, Replica> CommitSnapshot<'a, Row, Operation, Replica>
where
    Row: RetainedRecord,
    Row::Source: SnapshotEnvelope + CapturedPopulation<Operation, Record = Row> + CollectionSource,
    Operation: SnapshotRow<Row>,
    Replica: SnapshotRow<Row>,
{
    fn bind(original: &'a OriginalProjection<'a, Row>) -> Result<Self> {
        let source = original.source();
        let snapshot = source.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let rows = match snapshot.dataset.snapshot_streams().first() {
            Some(TelemetryStream::OperationalSamples) => {
                SnapshotRows::Operational(CapturedRows::<Operation>::verified_receipts(original)?)
            }
            Some(TelemetryStream::ReplicationSamples) => {
                if !source.partition_is_consistent()
                    || !snapshot.is_valid()
                    || original.selected_streams().count() != 1
                    || Replica::FAMILY.stream() != TelemetryStream::ReplicationSamples
                {
                    return Err(locate_error!(invalid()));
                }
                let points =
                    ReferencedRows::bind(original, TelemetryStream::ReplicationSamples, snapshot.records, |row| {
                        let (_, point) = Replica::read(source, &row.record).ok_or_else(|| locate_error!(invalid()))?;
                        Ok(point)
                    })?;
                if points.entries().len() != original.records().len() {
                    return Err(locate_error!(invalid()));
                }
                SnapshotRows::Replication(points)
            }
            _ => return Err(locate_error!(invalid())),
        };
        Ok(Self { original, rows })
    }
}
