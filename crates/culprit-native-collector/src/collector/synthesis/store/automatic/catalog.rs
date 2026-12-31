//! Bounded retained catalog heads are acquisition-time context, never proof of a historical executor or DDL continuity.
//! The newest query history is kept beside them, for captures that name statements without their texts.

use super::*;
use crate::collector::outbox::repository::{CaptureTx, JournalRead};
use crate::collector::synthesis::MAX_SYNTHESIS_RETAINED_VERSIONS;
use culprit_core::retained_synthesis::collected_evidence::reads_a_history;
use culprit_evidence::original_projection::{
    catalog::{places, qualify},
    references::RefusedOriginal,
};
use culprit_model::locate_error;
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
/// its engine. The texts of statements lie there only if their history says which state of the database its query IDs
/// belong to. After a restore, another statement can have the same ID.
fn filed_at(source: &CollectionDescription, companion: Companion) -> Result<Option<String>> {
    if source.target.database().is_none() {
        return Ok(None);
    }
    let is_certain = companion != Companion::StatementTexts
        || source.query_history().is_some_and(|history| history.query_id_owner(&source.target).is_some());
    if !is_certain || !source.partition_is_consistent() || !source.partition.places_database(&source.target) {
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
    let Some(scope) = filed_at(source, companion)? else {
        return Ok(());
    };
    heads::retain(tx, original, source, &scope, &family(companion)?, from, until)
}

/// Whether the capture beside this one belongs to its database, whatever time it is from.
fn belongs(
    companion: Companion,
    policy: &CatalogPolicy,
    primary: &SynthesisCapture,
    other: &CollectionDescription,
) -> bool {
    let (capture, primary) = (primary, primary.source());
    match companion {
        Companion::Catalog(_) => qualify(policy, primary, other).is_some(),
        // A history can be about the database itself, while the capture beside it names the server that counted.
        Companion::StatementTexts => {
            let is_same_place = other.partition == SourcePartition::Target || primary.partition == other.partition;
            primary.target == other.target && is_same_place && reads_a_history(primary, || capture.verified_original())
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
    let reads_a_history = reads_a_history(primary.source(), || primary.verified_original());
    let texts = family(Companion::StatementTexts)?;
    let places = places(primary.source());
    let (mut selected, mut broken) = (Vec::new(), Vec::new());
    let (mut dropped, mut others) = (false, places.is_empty());
    for partition in &places {
        let scope_key = place(primary.source(), partition)?;
        let missing = heads::dropped(conn, &scope_key, primary.original())?;
        dropped |= missing.iter().any(|family| reads_a_history || *family != texts);
        let mut families = std::collections::BTreeMap::<String, u32>::new();
        let listed = heads::select(conn, &scope_key, primary.original(), |hint| {
            let companion = companion(&hint.source).ok_or_else(|| locate_error!(integrity()))?;
            if filed_at(&hint.source, companion)?.as_deref() != Some(&scope_key) || family(companion)? != hint.family {
                return Err(locate_error!(integrity()));
            }
            let until = culprit_model::parse_utc_instant(&hint.until).map_err(|_| locate_error!(integrity()))?;
            Ok((hint, companion, until))
        })?;
        let can_belong = |broken: &heads::BrokenHint| {
            // A capture takes its catalogs from before it, and only some captures need the texts.
            if broken.family == texts { reads_a_history } else { !broken.is_newer }
        };
        broken.extend(listed.broken.into_iter().filter(can_belong).map(|broken| broken.refused));
        for (hint, companion, until) in listed.entries {
            let is_catalog = companion != Companion::StatementTexts;
            if is_catalog && until > as_of {
                continue;
            }
            if !belongs(companion, policy, primary, &hint.source) {
                others |= is_catalog;
                continue;
            }
            let count = families.entry(hint.family.clone()).or_default();
            if *count >= MAX_SYNTHESIS_RETAINED_VERSIONS {
                continue;
            }
            *count += 1;
            // The texts first. Without them this analysis can judge nothing, and a missing catalog costs it nothing.
            let version = if is_catalog { *count } else { 0 };
            selected.push((version, hint));
        }
    }
    // The newest of each kind first, so an older version takes no place that another kind needs.
    selected.sort_by_key(|(version, _)| *version);
    let has_catalog = selected.iter().any(|(version, _)| *version > 0);
    let catalogs = selected.into_iter().map(|(_, hint)| hint).collect();
    Ok(CatalogSelection { catalogs, broken, dropped, unqualified: others && !has_catalog })
}

pub(super) struct CatalogSelection {
    pub catalogs: Vec<CatalogHint>,
    /// What the queue remembers of these can't be right, so nobody can say whether they are catalogs of this database.
    pub broken: Vec<RefusedOriginal>,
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
        && belongs(companion, policy, anchor, catalog.source())
}
