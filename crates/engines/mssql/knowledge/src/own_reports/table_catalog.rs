//! What a scan's tables say about their own full-text and temporal configuration.
use super::explained;
use crate::{
    catalog::{
        interpretation::scan::{CatalogScan, Table},
        tables::{TableFullTextReport, TableTemporalReport},
    },
    facts::scan::OwnScan,
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{coverage::sources::TABLES, message};

pub(super) fn catalog<'a>(context: &ReportContext<'a>) -> CatalogScan<'a> {
    CatalogScan { engine: &context.server.engine, sources: context.sources }
}

pub(super) fn tables<Scan: OwnScan>(scan: &Scan) -> impl Iterator<Item = Table<'_>> {
    scan.tables().map(Table::from)
}

pub fn full_text<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<TableFullTextReport, Refused>> {
    let report = catalog(context).full_text(tables(scan));
    explained(TABLES, message!("view.table_full_text.invalid"), report)?.transpose()
}

pub fn temporal<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<TableTemporalReport, Refused>> {
    let report = catalog(context).temporal(tables(scan));
    explained(TABLES, message!("view.table_temporal.invalid"), report)?.transpose()
}
