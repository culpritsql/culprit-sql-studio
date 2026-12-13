use crate::registry::postgres::fixtures as test_support;
use culprit_core::telemetry::RequestFocusPolicy;
use culprit_core::{facts::postgres::project_postgres_progress as project, telemetry::*};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Error, ErrorCode, Result};
use culprit_pgwire_host::NativeRead;
use culprit_postgres_knowledge::request_work::progress::phase_fraction;
use culprit_postgres_provider::{
    capture::{current_work_budget, progress_budget as bounded_budget},
    native_test_support::inspection::{self, progress as reader},
};
use culprit_protocol::CollectionBudget;
mod copy;
mod index;
mod non_index_tests;
mod retained_tests;
use culprit_core::read_adapter::{
    BoundPostgresProgress as CapturedProgress, PostgresProgressRead as Acquired, bind_postgres_progress,
};
async fn capture<R: culprit_pgwire_host::QueryRead>(
    io: &mut R,
    endpoint: (&str, u16),
    pid: u32,
    original: Option<&ActivityRequestFocus>,
    budget: &CollectionBudget,
    mode: reader::Mode,
    grammar: &culprit_model::GrammarProfile,
) -> Result<Acquired> {
    if original.is_some_and(|focus| {
        !focus.is_valid() || matches!(mode, reader::Mode::CurrentWork) && !focus.is_current_request_work_focus()
    }) {
        return Err(CollectionStop::InvalidPage.error());
    }
    let read =
        reader::capture(io, endpoint, pid, original.map(ActivityRequestFocus::request_origin), budget, mode, grammar)
            .await?;
    bind_postgres_progress(read, original)
}

pub(crate) async fn capture_from<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    session: &str,
    original: Option<&ActivityRequestFocus>,
    budget: &CollectionBudget,
) -> Result<MaintenanceProgressSnapshot> {
    let pid = reader::session_pid(session)?;
    match capture(reader, (host, port), pid, original, budget, reader::Mode::Retained, inspection::owner().grammar())
        .await?
        .progress
    {
        CapturedProgress::Maintenance(snapshot) => Ok(snapshot),
        CapturedProgress::CurrentWork(_) => Err(CollectionStop::InvalidPage.error()),
    }
}
