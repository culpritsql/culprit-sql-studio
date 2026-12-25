//! Bounded retained catalog heads are acquisition-time context, never proof of a historical executor or DDL continuity.

use super::*;
use crate::collector::outbox::repository::{CaptureTx, JournalRead};
use crate::collector::synthesis::MAX_SYNTHESIS_RETAINED_VERSIONS;
use culprit_model::locate_error;
use culprit_model::time::ObservationBounds;
use culprit_protocol::DiagnosticCaptureRef;

fn dataset(source: &CollectionDescription) -> Option<SnapshotDataset> {
    let dataset = source.observation.snapshot()?.dataset;
    matches!(
        dataset,
        SnapshotDataset::Tables
            | SnapshotDataset::Indexes
            | SnapshotDataset::Columns
            | SnapshotDataset::ForeignKeys
            | SnapshotDataset::CheckConstraints
            | SnapshotDataset::Objects
            | SnapshotDataset::Triggers
            | SnapshotDataset::Partitions
            | SnapshotDataset::Statistics
            | SnapshotDataset::Settings
    )
    .then_some(dataset)
}

fn family(dataset: SnapshotDataset) -> Result<String> {
    crate::collector::synthesis::synthesis_metadata_key(&("synthesis-catalog-family-v1", dataset))
}

/// A route name/member process alone cannot prove a database incarnation across independent catalog captures.
/// Sources without a native database generation remain useful originals, with explicit missing catalog context.
fn scope(source: &CollectionDescription) -> Result<Option<String>> {
    let Some(database) = source.target.database() else { return Ok(None) };
    if database.incarnation.is_none() || !source.partition_is_consistent() || !source.partition.is_qualified() {
        return Ok(None);
    }
    crate::collector::synthesis::synthesis_metadata_key(&(
        "synthesis-catalog-scope-v1",
        &source.target,
        &source.partition,
    ))
    .map(Some)
}

pub(super) fn retain(
    tx: &CaptureTx<'_>,
    original: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    from: &str,
    until: &str,
) -> Result<()> {
    let Some(dataset) = dataset(source) else {
        return Ok(());
    };
    // Few versions are kept. The later parts of a large catalog would push out the last whole one.
    let continues =
        |source: &culprit_model::StateSourceCoverage| source.part.as_ref().is_some_and(|part| part.after.is_some());
    if source.observation.snapshot().is_some_and(|snapshot| snapshot.sources.iter().any(continues)) {
        return Ok(());
    }
    let Some(scope) = scope(source)? else {
        return Ok(());
    };
    heads::retain(tx, original, source, &scope, &family(dataset)?, from, until)
}

/// Results are metadata hints only. The caller reopens every selected body through the same canonical reader,
/// then checks these exact native scope and acquisition bounds before providing it to the pure analyzer.
pub(super) fn select(conn: &JournalRead<'_>, primary: &SynthesisCapture) -> Result<CatalogSelection> {
    let Some(scope_key) = scope(primary.source())? else { return Ok(CatalogSelection::UnknownScope) };
    let as_of = culprit_model::parse_utc_instant(primary.collected_from()).map_err(|_| locate_error!(integrity()))?;
    let candidates = heads::select(conn, &scope_key)?;
    let dropped = !heads::dropped(conn, &scope_key)?.is_empty();
    let mut selected = Vec::new();
    let mut families = std::collections::BTreeMap::<String, u32>::new();
    for hint in candidates {
        let heads::Hint { capture, source, from, until, family: retained_family } = hint;
        if !capture.is_valid()
            || scope(&source)?.as_deref() != Some(&scope_key)
            || dataset(&source).map(family).transpose()?.as_deref() != Some(&retained_family)
            || source.captured_range()?.scope_id != capture.source_scope_id
            || ObservationBounds::new(&from, &until).is_none()
        {
            return Err(locate_error!(integrity()));
        }
        let until_time = culprit_model::parse_utc_instant(&until).map_err(|_| locate_error!(integrity()))?;
        if until_time > as_of || capture.capture == primary.original().capture {
            continue;
        }
        let family = capture_journal::encode(&dataset(&source).ok_or_else(|| locate_error!(integrity()))?)?;
        let count = families.entry(family).or_default();
        if *count >= MAX_SYNTHESIS_RETAINED_VERSIONS {
            continue;
        }
        *count += 1;
        selected.push((*count, CatalogHint { capture, source, from, until, family: retained_family }));
    }
    // The newest of each kind first, so an older version takes no place that another kind needs.
    selected.sort_by_key(|(version, _)| *version);
    let catalogs = selected.into_iter().map(|(_, hint)| hint).collect();
    Ok(CatalogSelection::Known { catalogs, dropped })
}

pub(super) enum CatalogSelection {
    UnknownScope,
    Known {
        catalogs: Vec<CatalogHint>,
        /// Whether another kind has no entry because the queue needed its room.
        dropped: bool,
    },
}
pub(super) type CatalogHint = heads::Hint;

pub(super) fn matches_anchor(catalog: &SynthesisCapture, anchor: &SynthesisCapture) -> bool {
    if dataset(catalog.source()).is_none() {
        return false;
    }
    let (Ok(Some(left)), Ok(Some(right))) = (scope(catalog.source()), scope(anchor.source())) else { return false };
    let (Ok(until), Ok(as_of)) = (
        culprit_model::parse_utc_instant(catalog.collected_until()),
        culprit_model::parse_utc_instant(anchor.collected_from()),
    ) else {
        return false;
    };
    left == right && until <= as_of
}
