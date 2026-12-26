//! How the indexes and heaps are stored. The scan's own indexes, its heaps and each saved read stay separate reports,
//! and none is joined to another by its name.
use super::{
    explained, replayed,
    table_catalog::{catalog, tables},
};
use crate::{
    catalog::{
        indexes::configuration_report::{IndexConfigurationReport, explain_capture, unavailable},
        interpretation::scan::Index,
    },
    facts::scan::{OwnScan, SavedOriginals},
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{
    coverage::sources::{INDEXES, TABLES},
    message,
};

pub fn scanned<Scan: OwnScan, D>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Vec<Result<IndexConfigurationReport<D>, Refused>> {
    let invalid = || message!("view.index_configuration.invalid");
    let catalog = catalog(context);
    let indexes = explained(INDEXES, invalid(), catalog.indexes(scan.indexes().map(Index::from)));
    let heaps = explained(TABLES, invalid(), catalog.heaps(tables(scan)));
    let originals = replayed::<Scan, _>(
        SavedOriginals::IndexConfigurations.iter(scan),
        explain_capture,
        unavailable,
        invalid(),
        |shown, total| message!("view.index_configuration.presentation_limited", shown = shown, total = total),
    );
    [indexes, heaps].into_iter().flatten().filter_map(Result::transpose).chain(originals).collect()
}
