//! Files and allocated space. A chart that names its original is shown only together with that original.
use super::explained;
use crate::{
    facts::scan::{self, OwnScan},
    pressure_checks::allocation::FILE_CAPACITY_SOURCE,
    resources::space::{
        allocations::AllocationEvidence,
        report::{StorageReport, explain},
    },
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::message;

pub fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Option<Result<StorageReport, Refused>> {
    // Every engine's scan has charts of its space, and only this engine's have an original here.
    if context.server.engine != crate::ID {
        return None;
    }
    let read = scan::storage_read(scan);
    let report = AllocationEvidence::from_read(read, scan.spaces()).and_then(|_| read.map(explain).transpose());
    explained(FILE_CAPACITY_SOURCE, message!("view.storage.invalid"), report)?.transpose()
}
