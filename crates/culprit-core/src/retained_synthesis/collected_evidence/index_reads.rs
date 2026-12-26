//! For how long nobody read the indexes of a saved capture. The rule adds it up from what the captures before it knew.
use super::Result;
use super::own::{captures_of, read_of};
use crate::{SnapshotDraft as Snapshot, evidence::NativeProjection, telemetry::TelemetryRecord};
use culprit_checks::ledger::{self, SavedIndex};
use culprit_evidence::original_projection::catalog::provenance::CatalogProvenance;
use culprit_model::{
    Capability,
    finding::CatalogObjectRef,
    ledger::{EarlierPages, HourPage},
};

/// The capture itself is the first input of its analysis. The catalogs beside it follow.
const PRIMARY: u16 = 0;

/// `rows` says from which row of the capture each index came. Returns the page for the next capture.
pub(super) fn count_unread(
    original: &NativeProjection<'_>,
    rows: &CatalogProvenance,
    earlier: Option<&EarlierPages>,
    snapshot: &mut Snapshot,
) -> Result<Option<HourPage>> {
    // A login without the right to see the counters gets the indexes without them.
    let has_reads = snapshot.indexes.is_empty() || snapshot.indexes.iter().any(|index| index.reads.is_some());
    let Some(reads) = captures_of(&snapshot.server.engine).index_reads().filter(|_| has_reads) else {
        return Ok(None);
    };
    snapshot.set_index_usage_scope(Some(reads.scope));
    snapshot.server.deliver(Capability::IndexUsage);
    let records = original.records();
    let indexes = snapshot.indexes.iter_mut().filter_map(|index| {
        let row = rows.rows_of(PRIMARY, &CatalogObjectRef::from(&index.base)).next()?;
        let TelemetryRecord::Operational(row) = &records.get(row)?.row().record else { return None };
        Some(SavedIndex { index: &mut index.base, id: &row.key })
    });
    ledger::count_unread(read_of(original)?, reads, indexes.collect(), earlier)
}
