//! The baseline persists native metadata before any optional SQL or owner investigation.
use crate::{SourceReadMetrics, activity::census::CensusReader};
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
};
use culprit_core::read_adapter::{BoundFrozenReader, FrozenSource};
use culprit_core::{ErrorCode, Result, telemetry::*};
use culprit_mssql_knowledge::activity::MssqlActivityPoint;
use culprit_protocol::activity::ActivityFrame;
use std::sync::Arc;

const MAX_BASELINE_ROWS: u32 = 500;
const MAX_BASELINE_READER_QUERIES: u32 = 7;
const MAX_BASELINE_QUERIES: u32 = MAX_BASELINE_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;

pub(crate) fn bounded_budget(budget: &CollectionBudget) -> CollectionBudget {
    let mut bounded = budget.clone();
    bounded.max_snapshot_rows = bounded.max_snapshot_rows.min(MAX_BASELINE_ROWS);
    bounded.page_rows = bounded.page_rows.min(MAX_BASELINE_ROWS);
    bounded.max_queries = bounded.max_queries.min(MAX_BASELINE_QUERIES);
    bounded.statement_timeout_ms = bounded.statement_timeout_ms.min(1_000);
    bounded.total_timeout_ms = bounded.total_timeout_ms.min(15_000);
    bounded
}

type ActivitySource = FrozenSource<BoundFrozenReader<ActivityFrame<MssqlActivityPoint>, SourceReadMetrics>>;

pub type ActivityCensusCapture =
    Box<dyn culprit_read::NativeFrozenCapture<Frame = ActivityFrame<MssqlActivityPoint>, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &culprit_protocol::CollectionSubject,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<ActivityCensusCapture> {
    let scope = crate::activity::census_scope::CensusScope::from_subject(subject)?;
    let options = ReadOptions { budget: bounded_budget(budget), identity: IdentityDetail::Endpoint };
    let reader = ActivityReader::open_collection(pool, options, host, port)?.with_census_scope(scope);
    Ok(Box::new(CensusReader::new(reader, None)))
}
pub(super) fn for_profile(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
    admission: &SourceProfileAdmission,
) -> Result<ActivitySource> {
    culprit_core::facts::mssql::require_census_selection(request)?;
    let scope = crate::activity::census_scope::CensusScope::from_subject(&request.subject)?;
    if bounded_budget(&request.budget) != request.budget {
        return Err(culprit_model::Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let profile = culprit_core::read_adapter::SourceProfileGuard::new(request, admission)?;
    let options = ReadOptions { budget: request.budget.clone(), identity: IdentityDetail::Endpoint };
    let reader =
        ActivityReader::open_profiled_collection(pool, options, host, port, profile.clone())?.with_census_scope(scope);
    bind(CensusReader::new(reader, Some(profile)), request)
}

fn bind<R: crate::read::NativeRead + 'static>(
    reader: CensusReader<R>,
    request: &CollectionRequest,
) -> Result<ActivitySource> {
    culprit_core::facts::mssql::bind_census_capture(Box::new(reader), request, |work| {
        ReadWorkMetrics::from_mssql_session(work.client, work.session)
    })
}

#[cfg(test)]
pub(crate) async fn capture<R: crate::read::NativeRead>(
    reader: &mut ActivityReader<R>,
) -> Result<(CollectionDescription, Vec<ActivityObservation>)> {
    let frame = crate::activity::census::capture(reader, None).await?;
    Ok((
        culprit_core::facts::mssql::bind_census_description(&frame.context, frame.snapshot),
        frame.rows.into_iter().map(culprit_core::facts::mssql::bind_activity_point).collect(),
    ))
}

#[cfg(test)]
pub(crate) fn export_observations(records: Vec<crate::activity::ActivityRecord>) -> Vec<ActivityObservation> {
    crate::activity::census::redacted_points(records)
        .into_iter()
        .map(culprit_core::facts::mssql::bind_activity_point)
        .collect()
}

#[cfg(test)]
mod tests;
