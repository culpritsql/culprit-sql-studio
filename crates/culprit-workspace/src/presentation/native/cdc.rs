//! CDC text retains the shared bounded native log-capture renderer.
use crate::reports::mssql::CdcReport;
pub fn cdc(report: &CdcReport) -> String {
    super::change_capture::render(report.into())
}
#[cfg(test)]
mod tests;
