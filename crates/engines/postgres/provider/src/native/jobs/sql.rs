use super::*;
use culprit_model::UtcInstant;
use culprit_postgres_knowledge::timescale::jobs::{self, RunView};
use discovery::View;

pub(super) fn states(jobs: &View, statistics: Option<&View>, limit: u32) -> String {
    jobs::states(&jobs.columns, statistics.map(|view| &view.columns), limit)
}

pub(super) fn runs(view: &View, window: &TimescaleJobRunWindow, limit: u32) -> Result<String> {
    let kind = match view.capability.kind {
        TimescaleJobViewKind::History => RunView::History,
        TimescaleJobViewKind::Errors => RunView::Errors,
        _ => return Err(invalid()),
    };
    Ok(jobs::runs(kind, &view.columns, &UtcInstant::parse(&window.from)?, &UtcInstant::parse(&window.until)?, limit))
}
