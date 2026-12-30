//! Bind frozen requests to scripted sessions.
use super::*;
use crate::{
    activity::ActivityApproval,
    resources::test_support::{FakeRead, traced::ReadTrace},
};
use culprit_mssql_knowledge::query_store::reads::history::fixture::opening;
use culprit_mssql_knowledge::resources::reads::history::pool::settings::capture::PoolSettingsRequest;
use culprit_protocol::{CollectionBudget, CollectionSubject};

mod backup_history;
pub(in crate::telemetry) mod cache_entry;
mod change_capture;
mod cleanup;
mod event_files;
mod full_text;
mod pool_settings;
mod tuning;

/// A capture of a scripted server, and what it sent.
pub(in crate::telemetry) struct Scripted<D: FrozenRequest> {
    capture: FrozenCapture<D>,
    pub(in crate::telemetry) trace: Arc<ReadTrace>,
}

impl<D: FrozenRequest> std::ops::Deref for Scripted<D> {
    type Target = dyn NativeFrozenCapture<Frame = Frame<D>, Work = SourceReadMetrics>;
    fn deref(&self) -> &Self::Target {
        &*self.capture
    }
}

impl<D: FrozenRequest> std::ops::DerefMut for Scripted<D> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.capture
    }
}

/// Open a declared recipe on a scripted server, with what is left for its reads once its session is set up.
pub(in crate::telemetry) fn scripted<D: FrozenRequest>(
    id: &str,
    io: FakeRead,
    request: D,
    subject: &CollectionSubject,
    caller: &CollectionBudget,
    approval: Option<ActivityApproval>,
) -> Result<Scripted<D>> {
    let budget = crate::capture_budgets::bounded(id, caller);
    let queries = crate::capture_budgets::after_setup(budget.clone())?.max_queries;
    let (io, trace) = io.with_query_limit(queries).traced();
    let approval = approval.as_ref().map(ActivityApproval::binding);
    let capture = on_session(io, request, Opening { approval, ..opening(subject.clone(), budget) })?;
    Ok(Scripted { capture, trace })
}

type Replies = Vec<crate::read::ReadResult<Vec<crate::value::Rec>>>;
