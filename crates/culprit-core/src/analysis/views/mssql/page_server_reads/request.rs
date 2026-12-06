//! One source-qualified request counter is not an execution average or current statement attribution.
use super::{PageServerReadExplanation, Result};
use culprit_mssql::query_store::page_server_reads::report as owner;

pub fn explain_request(pages: &str) -> Result<PageServerReadExplanation> {
    let presentation = owner::explain_request(pages)?;
    Ok(PageServerReadExplanation {
        availability: presentation.availability,
        title: presentation.title,
        summary: presentation.summary,
        metrics: presentation.metrics,
        limitations: presentation.limitations,
        investigate: presentation.investigate,
        verify: presentation.verify,
    })
}
