//! Explicit MI history is one frozen native frame. No ordinary scan or resource collection is broadened.
use super::*;
use crate::{
    instance,
    read::{NativeStreamRead, invalid_data},
    resources::managed_instance as native,
};
use culprit_model::{Error, ErrorCode, SharedResourceIdentity, StateSourceCoverage, time::ObservationBounds};
use culprit_mssql_knowledge::read_sources::resources::MANAGED_INSTANCE_RESOURCES;
use culprit_mssql_knowledge::resources::managed_instance::{
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS, ManagedInstanceHistoryFrame,
    MssqlManagedInstanceResourceHistory, bounded_budget, owns_target, row_limit, supported_edition,
};
use culprit_protocol::{NativeReadContext, SourcePartition};
use culprit_read::NativeFrozenCapture;

pub struct ManagedInstanceSelection {
    owner: SharedResourceIdentity,
    window: Window,
    budget: CollectionBudget,
}

impl ManagedInstanceSelection {
    pub(in crate::telemetry) fn new(
        subject: &CollectionSubject,
        bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
        budget: &CollectionBudget,
    ) -> Result<Self> {
        subject.validate()?;
        let CollectionSubject::Shared { resource } = subject else { return Err(invalid_data()) };
        if !owns_target(&CollectionTarget::Shared(resource.clone())) {
            return Err(invalid_data());
        }
        let (from, until) = bounds;
        if until - from > chrono::Duration::seconds(MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                culprit_model::t!("collection.mssql_managed_instance.window"),
            ));
        }
        let budget = bounded_budget(budget);
        budget.validate()?;
        Ok(Self { owner: resource.clone(), window: Window::new(from, until)?, budget })
    }
}
pub type ManagedInstanceCapture =
    Box<dyn NativeFrozenCapture<Frame = ManagedInstanceHistoryFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(pool: Arc<Pool>, selection: ManagedInstanceSelection) -> Result<ManagedInstanceCapture> {
    let io = Session::collection(pool, selection.budget.clone())?;
    Ok(Box::new(Reader { io, selection, original: None }))
}
struct Reader<R: NativeStreamRead> {
    io: R,
    selection: ManagedInstanceSelection,
    original: Option<Original>,
}
struct Original {
    observation: instance::Observation,
    context: Option<instance::Context>,
    connection: u64,
    observed_at: String,
}
fn connection<R: NativeStreamRead>(reader: &R) -> Result<u64> {
    reader.connection_generation().filter(|value| *value > 0).ok_or_else(|| CollectionStop::SourceUnavailable.error())
}
fn require_connection<R: NativeStreamRead>(reader: &R, expected: u64) -> Result<()> {
    if connection(reader)? == expected { Ok(()) } else { Err(CollectionStop::SourceChanged.error()) }
}
fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}
#[async_trait]
impl<R: NativeStreamRead> NativeFrozenCapture for Reader<R> {
    type Frame = ManagedInstanceHistoryFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        let before = instance::observe(&mut self.io).await?;
        let owner = before.identity().ok_or_else(unsupported)?.clone();
        let target = CollectionTarget::Shared(owner.clone());
        if self.selection.owner != owner {
            return Err(CollectionStop::SourceChanged.error());
        }
        let generation = connection(&self.io)?;
        let layout = if supported_edition(before.edition) {
            native::layout(&mut self.io, before.major).await?
        } else {
            native::Layout::unsupported()
        };
        require_connection(&self.io, generation)?;
        let selected = &self.selection.window;
        let (context, observed_at, coverage, native_rows, records) = if layout.available()
            && supported_edition(before.edition)
        {
            let context = before.context(&mut self.io).await?.ok_or_else(unsupported)?;
            require_connection(&self.io, generation)?;
            let read =
                native::read(&mut self.io, selected, &layout, row_limit(&self.selection.budget), &context).await?;
            if ObservationBounds::new(&before.observed_at, &read.observed_at).is_none() {
                return Err(CollectionStop::SourceChanged.error());
            }
            let mut coverage = StateSourceCoverage::observed(
                MANAGED_INSTANCE_RESOURCES.id.into(),
                read.records.len() as u32,
                !read.records.is_empty() && !read.limited,
            );
            if read.limited {
                coverage.stopped = Some(CollectionStop::RowLimit);
            }
            (Some(context), read.observed_at, coverage, read.native_rows, read.records)
        } else {
            let coverage =
                StateSourceCoverage::unavailable(MANAGED_INSTANCE_RESOURCES.id.into(), layout.unavailable_code(), None);
            (None, before.observed_at.clone(), coverage, 0, Vec::new())
        };
        require_connection(&self.io, generation)?;
        let current_reader = if let Some(context) = &context {
            Some(Box::new(NativeReadContext {
                target: target.clone(),
                partition: SourcePartition::InstanceLocal {
                    member: Some(owner.clone()),
                    epoch: Some(context.capture_epoch()?),
                },
                observed_from: observed_at.clone(),
                observed_until: observed_at.clone(),
                database_writable: None,
            }))
        } else {
            None
        };
        let history = MssqlManagedInstanceResourceHistory {
            from: selected.from.to_rfc3339(),
            until: selected.until.to_rfc3339(),
            native_engine_edition: before.edition,
            observed_at: observed_at.clone(),
            current_reader,
            coverage,
            native_rows,
            layout: layout.native,
        };
        self.original = Some(Original { observation: before, context, connection: generation, observed_at });
        Ok(ManagedInstanceHistoryFrame { owner, history, samples: records })
    }
    async fn verify(&mut self) -> Result<bool> {
        let before = self.original.as_ref().ok_or_else(invalid_data)?;
        if connection(&self.io)? != before.connection {
            return Ok(false);
        }
        let after = instance::observe(&mut self.io).await?;
        if connection(&self.io)? != before.connection
            || !before.observation.same_process(&after)
            || ObservationBounds::new(&before.observed_at, &after.observed_at).is_none()
        {
            return Ok(false);
        }
        if let Some(context) = &before.context
            && after.context(&mut self.io).await?.as_ref() != Some(context)
        {
            return Ok(false);
        }
        Ok(connection(&self.io)? == before.connection)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests;
