//! Full-text populations belong to the selected object and physical session at both observation bounds.

use crate::catalog::reads::full_text_populations as native;
use crate::local_source::Context;
use crate::operations::full_text_populations::{FullTextPopulationFrame, MssqlFullTextPopulationTarget};
use crate::operations::full_text_populations::{FullTextPopulationOrigin, MAX_FULL_TEXT_POPULATIONS};
use crate::row::invalid_data;
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext};

// Include original and final authority, selected runtime, admission, clock and target checks.
pub const MAX_READER_QUERIES: u32 = 11;
const NATIVE_STATUS_MAJOR: u32 = 11;
const SERVER_PERFORMANCE_STATE_MAJOR: u32 = 16;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_FULL_TEXT_POPULATIONS),
        page_rows: requested.page_rows.min(16),
        page_bytes: requested.page_bytes.min(64 * 1024),
        total_bytes: requested.total_bytes.min(256 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

pub struct Capture {
    host: String,
    port: u16,
    target: MssqlFullTextPopulationTarget,
    limit: u32,
    original: Option<(Context, String)>,
}

impl FrozenRequest for MssqlFullTextPopulationTarget {
    type Capture = Capture;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Capture> {
        Ok(Capture { host, port, target: self, limit: budget.max_snapshot_rows, original: None })
    }
}
pub fn require_owner(context: &Context, target: &MssqlFullTextPopulationTarget) -> Result<native::StatePermission> {
    let azure = context.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
    if context.activity.major < NATIVE_STATUS_MAJOR
        || !(azure || crate::instance::supports_profile(context.activity.edition, context.activity.major))
    {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    context.require_server()?;
    if !context.is_qualified()
        || !context.source_partition()?.is_qualified()
        || context.connection_generation().is_none_or(|value| value == 0)
        || context.activity.writable.is_none()
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if context.database_id != target.table.database_id {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(if context.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
        native::StatePermission::AzureDatabase
    } else if context.activity.major >= SERVER_PERFORMANCE_STATE_MAJOR {
        native::StatePermission::ServerPerformanceState
    } else {
        native::StatePermission::ServerState
    })
}
#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = FullTextPopulationFrame;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<FullTextPopulationFrame> {
        self.original = None;
        let before = Context::read(io, &self.host, self.port).await?;
        let permission = require_owner(&before, &self.target)?;
        if before.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            crate::resources::reads::admission::admit_resources(io).await
        } else {
            crate::resources::reads::instance_admission::admit_instance_resources(io).await
        }
        .map_err(ReadError::into_error)?;
        let read = native::read(io, &self.target, self.limit, permission).await?;
        let (until, _) = crate::session::clock(io).await?;
        let bounds =
            ObservationBounds::new(&before.activity.at, &until).ok_or_else(|| CollectionStop::SourceChanged.error())?;
        if !bounds.contains(&read.point.metadata.observed_at) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target: before.activity.database.clone().into(),
            partition: before.source_partition()?,
            observed_from: before.activity.at.clone(),
            observed_until: until,
            database_writable: before.activity.writable,
        };
        let origin =
            FullTextPopulationOrigin { metadata: read.point.metadata.clone(), context, target: self.target.clone() };
        let coverage = read.coverage.clone();
        let rows = read.observations(&origin.context, &origin.target)?;
        self.original = Some((before, origin.context.observed_until.clone()));
        Ok(FullTextPopulationFrame { origin, coverage, rows })
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let (before, until) = self.original.as_ref().ok_or_else(invalid_data)?;
        let target = native::target(io, &self.target).await?;
        if ObservationBounds::new(until, &target.metadata.observed_at).is_none() {
            return Ok(false);
        }
        let after = before.recheck(io, &self.host, self.port).await?;
        require_owner(&after, &self.target)?;
        Ok(before.same_source(&after)
            && before.database_wide == after.database_wide
            && before.completed(&after).is_ok()
            && ObservationBounds::new(&target.metadata.observed_at, &after.activity.at).is_some())
    }
}
