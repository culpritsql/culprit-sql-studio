//! Bind the portable write-upkeep diagnosis to the registered check slot.
use super::{Capability, Category, CheckInfo, Finding, measured_writes};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::indexes::diagnosis::catalog_check;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::{CatalogRule, overindexed::IndexWrites};
use culprit_model::IndexWriteAccounting;
use culprit_model::t;

pub(crate) use culprit_checks::indexes::overindexed::{MANY_INDEXES, MANY_WRITES_A_DAY};

const ID: &str = "over-indexed";

pub(crate) fn over_indexed_declaration() -> culprit_check_kit::CheckDecl {
    CatalogRule::OverIndexed.declaration(culprit_model::CheckId::parse(ID).expect("declared check ID"))
}

pub fn over_indexed_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = over_indexed_declaration();
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.over_indexed.info.title"),
        category: Category::Indexes,
        engines: roster.engines().filter(|owner| declaration.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::TableStats],
        description: t!("check.over_indexed.info.description"),
    }
}

check!(
    OverIndexedCheck: over_indexed_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::Writes)],
);

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    catalog_check(source, scan, CatalogRule::OverIndexed, over_indexed_declaration())
}

/// [`measured_writes`] without the updates that maintain no index: PostgreSQL's HOT updates change no indexed column
/// and stay on their page, so they write no index entry at all.
pub(crate) fn index_writes_in(
    snapshot: &Snapshot,
    t: &crate::TableStat,
    profile: &culprit_model::Profile,
) -> Option<IndexWrites> {
    index_writes_for(snapshot, t, profile.index_write_accounting())
}

fn index_writes_for(
    snapshot: &Snapshot,
    t: &crate::TableStat,
    accounting: IndexWriteAccounting,
) -> Option<IndexWrites> {
    let (total, days) = measured_writes(snapshot, &t.schema, &t.name)?;
    Some(IndexWrites::observed(total, days, t.storage.as_ref().and_then(|s| s.hot_updates), t.updates, accounting))
}
