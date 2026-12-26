//! Bounded retained catalog heads are acquisition-time context, never proof of a historical executor or DDL continuity.
//! The newest query history is kept beside them, for captures that name statements without their texts.

use super::*;
use crate::collector::outbox::repository::{CaptureTx, JournalRead};
use crate::collector::synthesis::MAX_SYNTHESIS_RETAINED_VERSIONS;
use culprit_core::retained_synthesis::collected_evidence::needs_statements;
use culprit_evidence::original_projection::catalog::{places, qualify};
use culprit_model::locate_error;
use culprit_model::time::ObservationBounds;
use culprit_protocol::{DiagnosticCaptureRef, SourcePartition, synthesis_catalog::CatalogPolicy};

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

/// What an analysis can read beside the capture that it is about.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Companion {
    Catalog(SnapshotDataset),
    StatementTexts,
}

pub(super) fn holds_statements(source: &CollectionDescription) -> bool {
    source.query_history().is_some()
}

pub(super) fn companion(source: &CollectionDescription) -> Option<Companion> {
    if holds_statements(source) { Some(Companion::StatementTexts) } else { dataset(source).map(Companion::Catalog) }
}

fn family(companion: Companion) -> Result<String> {
    match companion {
        Companion::Catalog(dataset) => {
            crate::collector::synthesis::synthesis_metadata_key(&("synthesis-catalog-family-v1", dataset))
        }
        Companion::StatementTexts => {
            crate::collector::synthesis::synthesis_metadata_key(&("synthesis-statement-texts-v1",))
        }
    }
}

/// Catalogs lie under the address of their database. That doesn't prove much, so `qualify` judges each one by the rule of
/// its engine. The texts of statements lie only under a database that nobody can mistake for another one.
fn filed_at(source: &CollectionDescription, companion: Companion) -> Result<Option<String>> {
    let Some(database) = source.target.database() else { return Ok(None) };
    let is_certain = companion != Companion::StatementTexts || database.incarnation.is_some();
    if !is_certain || !source.partition_is_consistent() || !source.partition.is_qualified() {
        return Ok(None);
    }
    place(source, &source.partition).map(Some)
}

fn place(source: &CollectionDescription, partition: &SourcePartition) -> Result<String> {
    crate::collector::synthesis::synthesis_metadata_key(&("synthesis-catalog-scope-v1", &source.target, partition))
}

pub(super) fn retain(
    tx: &CaptureTx<'_>,
    original: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    from: &str,
    until: &str,
) -> Result<()> {
    let Some(companion) = companion(source) else {
        return Ok(());
    };
    // Few versions are kept. The later parts of a large catalog would push out the last whole one.
    let continues =
        |source: &culprit_model::StateSourceCoverage| source.part.as_ref().is_some_and(|part| part.after.is_some());
    if source.observation.snapshot().is_some_and(|snapshot| snapshot.sources.iter().any(continues)) {
        return Ok(());
    }
    let Some(scope) = filed_at(source, companion)? else {
        return Ok(());
    };
    heads::retain(tx, original, source, &scope, &family(companion)?, from, until)
}

/// Whether the capture beside this one belongs to its database, whatever time it is from.
fn belongs(
    companion: Companion,
    policy: &CatalogPolicy,
    primary: &CollectionDescription,
    other: &CollectionDescription,
) -> bool {
    match companion {
        Companion::Catalog(_) => qualify(policy, primary, other).is_some(),
        Companion::StatementTexts => {
            needs_statements(primary) && primary.target == other.target && primary.partition == other.partition
        }
    }
}

/// Results are metadata hints only. The caller reopens every selected body through the same canonical reader,
/// then checks these exact native scope and acquisition bounds before providing it to the pure analyzer.
pub(super) fn select(
    conn: &JournalRead<'_>,
    primary: &SynthesisCapture,
    policy: &CatalogPolicy,
) -> Result<CatalogSelection> {
    let as_of = culprit_model::parse_utc_instant(primary.collected_from()).map_err(|_| locate_error!(integrity()))?;
    let needs_statements = needs_statements(primary.source());
    let texts = family(Companion::StatementTexts)?;
    let places = places(primary.source());
    let (mut selected, mut dropped, mut others) = (Vec::new(), false, places.is_empty());
    for partition in &places {
        let scope_key = place(primary.source(), partition)?;
        let missing = heads::dropped(conn, &scope_key, primary.original())?;
        dropped |= missing.iter().any(|family| needs_statements || *family != texts);
        let mut families = std::collections::BTreeMap::<String, u32>::new();
        for hint in heads::select(conn, &scope_key)? {
            let heads::Hint { capture, source, from, until, family: retained_family } = hint;
            let companion = companion(&source).ok_or_else(|| locate_error!(integrity()))?;
            if !capture.is_valid()
                || filed_at(&source, companion)?.as_deref() != Some(&scope_key)
                || family(companion)? != retained_family
                || source.captured_range()?.scope_id != capture.source_scope_id
                || ObservationBounds::new(&from, &until).is_none()
            {
                return Err(locate_error!(integrity()));
            }
            let until_time = culprit_model::parse_utc_instant(&until).map_err(|_| locate_error!(integrity()))?;
            let is_catalog = companion != Companion::StatementTexts;
            if capture.capture == primary.original().capture || (is_catalog && until_time > as_of) {
                continue;
            }
            if !belongs(companion, policy, primary.source(), &source) {
                others |= is_catalog;
                continue;
            }
            let count = families.entry(retained_family.clone()).or_default();
            if *count >= MAX_SYNTHESIS_RETAINED_VERSIONS {
                continue;
            }
            *count += 1;
            // The texts first. Without them this analysis can judge nothing, and a missing catalog costs it nothing.
            let version = if is_catalog { *count } else { 0 };
            selected.push((version, CatalogHint { capture, source, from, until, family: retained_family }));
        }
    }
    // The newest of each kind first, so an older version takes no place that another kind needs.
    selected.sort_by_key(|(version, _)| *version);
    let has_catalog = selected.iter().any(|(version, _)| *version > 0);
    let catalogs = selected.into_iter().map(|(_, hint)| hint).collect();
    Ok(CatalogSelection { catalogs, dropped, unqualified: others && !has_catalog })
}

pub(super) struct CatalogSelection {
    pub catalogs: Vec<CatalogHint>,
    /// Whether the queue needed the room of a capture that this analysis would have read.
    pub dropped: bool,
    /// Whether nobody can say for any catalog that it is of this database.
    pub unqualified: bool,
}
pub(super) type CatalogHint = heads::Hint;

pub(super) fn matches_anchor(catalog: &SynthesisCapture, anchor: &SynthesisCapture, policy: &CatalogPolicy) -> bool {
    let Some(companion) = companion(catalog.source()) else { return false };
    let (Ok(until), Ok(as_of)) = (
        culprit_model::parse_utc_instant(catalog.collected_until()),
        culprit_model::parse_utc_instant(anchor.collected_from()),
    ) else {
        return false;
    };
    // A query keeps its text as long as its entry lives, so the texts may be newer than the capture.
    (companion == Companion::StatementTexts || until <= as_of)
        && matches!(filed_at(catalog.source(), companion), Ok(Some(_)))
        && belongs(companion, policy, anchor.source(), catalog.source())
}
