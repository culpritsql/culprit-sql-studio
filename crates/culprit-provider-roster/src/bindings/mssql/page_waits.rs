//! Apply the owner’s page-wait report to native captures in provider tests.
use crate::mssql::telemetry::{ActivityObservation, CollectionDescription, PageWaitObservation};
use culprit_model::{SourceOutcome, engine_access::EngineAccess, error::Result};
use culprit_mssql::request_work::page_waits::report::PageWaitReport;

pub type PageWaitActivityEvidence<'a> =
    culprit_mssql::request_work::page_waits::report::activity::PageWaitActivityEvidence<
        'a,
        CollectionDescription,
        ActivityObservation,
    >;

pub fn explain(
    observations: &[&PageWaitObservation],
    source: Option<&SourceOutcome>,
    activity: Option<PageWaitActivityEvidence<'_>>,
    engine: EngineAccess,
) -> Result<PageWaitReport> {
    culprit_mssql::request_work::page_waits::report::explain(observations, source, activity, engine)
}
