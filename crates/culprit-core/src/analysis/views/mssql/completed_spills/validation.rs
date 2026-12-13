use super::{CompletedSpillEvidence, CompletedSpillRecord, Result, SnapshotDataset, SourceObservation, invalid, owner};
use culprit_model::locate_error;
use culprit_mssql::plan_cache::runtime::read::{cached_statement_read_id, cached_statement_read_key};
use culprit_protocol::NativeReadContext;
use culprit_protocol::captured_snapshot::population;

pub(super) struct BoundRows<Row> {
    pub context: NativeReadContext,
    pub native_rows: u32,
    pub rows: Vec<Row>,
}

pub(super) fn capture<'a, Row>(
    input: &CompletedSpillEvidence<'a>,
    accepted: &[SnapshotDataset],
    project: impl Fn(&'a CompletedSpillRecord<'a>, SnapshotDataset) -> Result<Row>,
) -> Result<BoundRows<Row>> {
    let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &input.source.observation else {
        return Err(locate_error!(invalid()));
    };
    if !accepted.contains(&snapshot.dataset)
        || input.source.target.engine() != culprit_portable_roster::engine_ids::MSSQL
        || input.source.target.database().is_none()
        || !culprit_model::ids::valid_evidence_key(&input.source.source)
        || input.rows.len() > snapshot.records as usize
    {
        return Err(locate_error!(invalid()));
    }
    let context = input.source.snapshot_read_context().map_err(|_| locate_error!(invalid()))?;
    let read_key = cached_statement_read_key(input.read_id, input.source).map_err(|_| locate_error!(invalid()))?;
    let capture = owner::binding::original(&read_key, snapshot.records, input.rows.iter().map(|row| &row.reference))?;
    if let Some(original) = capture
        && input.read_id != cached_statement_read_id(&original.capture).map_err(|_| locate_error!(invalid()))?
    {
        return Err(locate_error!(invalid()));
    }

    let mut rows = Vec::with_capacity(input.rows.len());
    let keys = input.rows.iter().map(|row| {
        let key = row.verified_key(input.source)?;
        rows.push(project(row, snapshot.dataset)?);
        Ok(key)
    });
    population::validate(&snapshot.sources, input.read_complete, keys, Some(input.sources))?;
    Ok(BoundRows { context, native_rows: snapshot.records, rows })
}
