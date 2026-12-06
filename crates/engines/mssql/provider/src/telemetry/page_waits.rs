//! Explicit current page targets: native acquisition is identical to scans, while FrozenSource owns delivery.
use crate::read::ReadSession;
use culprit_protocol::CollectionBudget;

#[cfg(test)]
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, invalid_data},
    sources,
};
#[cfg(test)]
use culprit_core::{Result, telemetry::*};
#[cfg(test)]
use culprit_mssql_knowledge::dataset::MssqlDataset;
#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
pub(super) struct PageWaitSource {
    inner: Box<dyn TelemetrySource>,
}

#[cfg(test)]
impl PageWaitSource {
    pub fn new(pool: Arc<Pool>, request: &CollectionRequest, host: String, port: u16) -> Result<Self> {
        let request = bounded_request(request)?;
        let options = ReadOptions { budget: request.budget.clone(), identity: IdentityDetail::Endpoint };
        Self::from_reader(ActivityReader::open_collection(pool, options, host, port)?, &request)
    }
}
#[cfg(test)]
fn page_target_selection(selection: &CollectionSelection) -> Option<&culprit_core::facts::MssqlFact> {
    let CollectionSelection::Snapshot { source: None, focus: None, target: Some(target), partition: None, .. } =
        selection
    else {
        return None;
    };
    match target.as_ref() {
        culprit_core::facts::EngineFact::Mssql(fact) => Some(fact),
        _ => None,
    }
}

#[cfg(test)]
pub(super) fn bounded_request(request: &CollectionRequest) -> Result<CollectionRequest> {
    request.validate()?;
    let mut bounded = request.clone();
    bounded.budget = if matches!(
        page_target_selection(&request.selection),
        Some(culprit_core::facts::MssqlFact::PageTaskHoldersSelection(_))
    ) {
        holder_budget(&request.budget)
    } else if matches!(
        page_target_selection(&request.selection),
        Some(culprit_core::facts::MssqlFact::PageWaitWritersSelection(_))
    ) {
        writer_budget(&request.budget)
    } else if request.focus().is_some() {
        focused_budget(&request.budget)
    } else {
        bounded_budget(&request.budget)
    };
    bounded.budget.validate()?;
    Ok(bounded)
}

pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, crate::page_waits::bounded_budget(requested))
}
pub(super) fn holder_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, crate::activity::page_targets::holders::bounded_budget(requested))
}
/// The ordinary eighteen-query page profile plus a finite roster, guarded payload and final page/source checks.
/// This is a safety envelope, not a cost qualification or a change to default collection.
pub(super) fn writer_budget(requested: &CollectionBudget) -> CollectionBudget {
    const MAX_WRITER_QUERIES: u32 = 28;
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_WRITER_QUERIES + ReadSession::SESSION_SETUP_QUERIES),
        max_plan_bytes: requested.max_plan_bytes.min(64 * 1024),
        ..focused_budget(requested)
    }
}
pub(super) fn focused_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = bounded_budget(requested);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(1);
    budget.page_rows = budget.page_rows.min(1);
    budget
}
#[cfg(test)]
impl PageWaitSource {
    pub(super) fn from_reader<R: NativeRead + 'static>(
        reader: ActivityReader<R>,
        request: &CollectionRequest,
    ) -> Result<Self> {
        use culprit_core::facts::{EngineFact, MssqlFact};
        request.validate()?;
        if matches!(
            page_target_selection(&request.selection),
            Some(
                MssqlFact::PageWaitWritersSelection(_)
                    | MssqlFact::PageTaskHoldersSelection(_)
                    | MssqlFact::PageWaitTasksSelection { .. }
            )
        ) && request.subject != CollectionSubject::Database
        {
            return Err(invalid_data());
        }
        if !matches!(
            &request.subject,
            CollectionSubject::Database
                | CollectionSubject::Shared {
                    resource: SharedResourceIdentity { kind: SharedResourceKind::Instance, .. }
                }
        ) {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        let valid_selection = match &request.selection {
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                source: None,
                focus: None,
                target: None,
                partition: None,
            }
            | CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                source: None,
                focus: Some(SnapshotSelectionFocus::Wait(_)),
                target: None,
                ..
            } => true,
            CollectionSelection::Snapshot {
                dataset,
                source: None,
                focus: None,
                target: Some(target),
                partition: None,
            } => {
                matches!(
                    (dataset, target.as_ref()),
                    (
                        SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                        EngineFact::Mssql(MssqlFact::PageWaitTasksSelection { .. })
                    ) | (
                        SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters),
                        EngineFact::Mssql(MssqlFact::PageWaitWritersSelection(_))
                    ) | (
                        SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders),
                        EngineFact::Mssql(MssqlFact::PageTaskHoldersSelection(_))
                    )
                )
            }
            _ => false,
        };
        if !valid_selection {
            return Err(invalid_data());
        }
        if matches!(
            &request.selection,
            CollectionSelection::Snapshot { dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets), .. }
        ) {
            let population = culprit_core::facts::mssql::page_population_request(request)?;
            let native = super::page_population::from_reader(reader, population);
            let source = culprit_core::facts::mssql::bind_page_population_capture(
                native,
                request,
                culprit_core::facts::mssql::bind_reader_work,
            )?;
            return Ok(Self { inner: Box::new(source) });
        }
        #[cfg(test)]
        if matches!(page_target_selection(&request.selection), Some(MssqlFact::PageTaskHoldersSelection(_))) {
            use culprit_core::facts::mssql::{bind_holder_capture, holder_request, holder_wire_size};
            let lookup = holder_request(request)?;
            let native = super::page_holders::from_reader(reader, lookup, holder_wire_size);
            let source = bind_holder_capture(native, request, |work| {
                ReadWorkMetrics::from_mssql_session(work.client, work.session)
            })?;
            return Ok(Self { inner: Box::new(source) });
        }
        let lookup = culprit_core::facts::mssql::writer_request(request)?;
        let native = super::page_writers::from_reader(reader, lookup, culprit_core::facts::mssql::writer_wire_size);
        let source = culprit_core::facts::mssql::bind_writer_capture(native, request, |work| {
            ReadWorkMetrics::from_mssql_session(work.client, work.session)
        })?;
        Ok(Self { inner: Box::new(source) })
    }
}
#[cfg(test)]
#[async_trait::async_trait]
impl TelemetrySource for PageWaitSource {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.inner.describe().await
    }
    fn query_count(&self) -> u32 {
        self.inner.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.inner.read_metrics()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        self.inner.read_page(stream, cursor).await
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.inner.finish().await
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests;
