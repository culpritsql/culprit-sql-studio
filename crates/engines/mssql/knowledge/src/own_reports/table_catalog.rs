//! What the reports about the tables and indexes of a database share.
use crate::{
    catalog::interpretation::scan::{CatalogScan, Table},
    facts::scan::OwnScan,
};
use culprit_check_kit::own_reports::ReportContext;

pub(super) fn catalog<'a>(context: &ReportContext<'a>) -> CatalogScan<'a> {
    CatalogScan { engine: &context.server.engine, sources: context.sources }
}

pub(super) fn tables<Scan: OwnScan>(scan: &Scan) -> impl Iterator<Item = Table<'_>> {
    scan.tables().map(Table::from)
}
