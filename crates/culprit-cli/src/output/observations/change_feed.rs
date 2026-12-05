use culprit_core::ChangeFeedReport;
pub(crate) fn change_feed(report: &ChangeFeedReport) -> String {
    super::change_capture::render(report.into())
}
#[cfg(test)]
mod tests;
