use culprit_core::reports::mssql::ChangeFeedReport;
pub fn change_feed(report: &ChangeFeedReport) -> String {
    super::change_capture::render(report.into())
}
#[cfg(test)]
mod tests;
