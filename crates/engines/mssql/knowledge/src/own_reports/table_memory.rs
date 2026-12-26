//! Memory that memory-optimized tables use. A later scan says nothing about the tables of an earlier read.
use super::{count, replayed};
use crate::{
    facts::scan::{OwnScan, SavedOriginals},
    operations::table_memory::{TableMemoryReport, explain_capture, unavailable},
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::message;

pub fn scanned<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Vec<Result<TableMemoryReport, Refused>> {
    replayed::<Scan, _>(
        SavedOriginals::TableMemory.iter(scan),
        explain_capture,
        unavailable,
        message!("view.table_memory.invalid"),
        |shown, total| message!("view.table_memory.presentation_limited", shown = count(shown), total = count(total)),
    )
}
