//! Bind the owner's section preparation to the concrete retained report.

use crate::NativeDetail;
use crate::analysis::pipeline::operational_reports::Step;
use culprit_mssql::{operational_sections as slot, own_reports as own};

pub(in crate::analysis::pipeline) const STEPS: &[Step] = &[
    slot::PAGE_WAITS.bind(|report| report.scanned(own::page_waits::scanned, NativeDetail::PageWaits)),
    slot::QUERY_COMPILATION
        .bind(|report| report.scanned(own::query_compilation::scanned, NativeDetail::QueryCompilation)),
    slot::PAGE_SERVER_READS
        .bind(|report| report.scanned(own::page_server_reads::scanned, NativeDetail::PageServerReads)),
    slot::COMPLETED_SPILLS.bind(|report| report.scanned(own::completed_spills::scanned, NativeDetail::CompletedSpills)),
];
