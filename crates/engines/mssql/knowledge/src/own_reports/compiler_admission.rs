//! Requests that wait for the memory to compile. Nothing here borrows the statements of the scan or the host's clock.
use super::explained;
use crate::facts::scan::{self, OwnScan};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{Error, message, t};
use culprit_mssql_portable::reports::admission::CompilerAdmissionReport;

pub fn scanned<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<CompilerAdmissionReport, Refused>> {
    let read = scan::compiler_admission(scan)?;
    let report = if read.fits_database(&context.server.database) {
        read.explain(context.source(&read.source))
    } else {
        Err(Error::invalid(t!("view.compiler_admission.invalid")))
    };
    explained(&read.source, message!("view.compiler_admission.invalid"), report)
}
