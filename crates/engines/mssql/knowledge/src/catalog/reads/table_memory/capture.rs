//! Table memory belong to the selected object and physical session at both observation bounds.

use crate::catalog::reads::table_memory as native;
use crate::local_source::Context;
use crate::operations::table_memory::{TableMemoryCoverage, TableMemoryFrame, TableMemoryOrigin};
use crate::row::invalid_data;
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext};

// Context3 + target1 + pressure1 + DMV/frame1 + clock1 + final target1/Context3 = 11 reads.
// The driver separately reserves its session setup query.
pub const MAX_READER_QUERIES: u32 = 11;
const MAX_BYTES: u32 = 64 * 1024;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(1),
        page_rows: requested.page_rows.min(1),
        page_bytes: requested.page_bytes.min(MAX_BYTES),
        total_bytes: requested.total_bytes.min(MAX_BYTES),
        max_pages: requested.max_pages.min(1),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}
pub struct Capture {
    host: String,
    port: u16,
    target: MssqlObjectIdentity,
    original: Option<(Context, native::TargetPoint, String)>,
}

/// The table whose memory is read.
pub struct TableMemoryRequest(pub MssqlObjectIdentity);

impl FrozenRequest for TableMemoryRequest {
    type Capture = Capture;
    fn capture(self, Opening { host, port, .. }: Opening) -> Result<Capture> {
        Ok(Capture { host, port, target: self.0, original: None })
    }
}
fn require_owner(owner: &Context, target: &MssqlObjectIdentity) -> Result<()> {
    if !owner.activity.version()?.supports_table_memory() {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    owner.require_server()?;
    if !owner.is_qualified()
        || !owner.source_partition()?.is_qualified()
        || owner.connection_generation().is_none_or(|generation| generation == 0)
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if owner.database_id != target.database_id {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = TableMemoryFrame;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<TableMemoryFrame> {
        self.original = None;
        let before = Context::read(io, &self.host, self.port).await?;
        require_owner(&before, &self.target)?;
        let permission = native::permission(before.activity.major);
        let mut selected = native::target(io, &self.target, permission).await?;
        if selected.writable() != before.activity.writable.ok_or_else(invalid_data)?
            || ObservationBounds::new(&before.activity.at, &selected.metadata.observed_at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let point = if selected.metadata.available() {
            if before.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
                crate::resources::reads::admission::admit_resources(io).await
            } else {
                crate::resources::reads::instance_admission::admit_instance_resources(io).await
            }
            .map_err(ReadError::into_error)?;
            let read = native::read(io, &self.target, &selected, permission).await?;
            selected = read.selected;
            read.point
        } else {
            None
        };
        let (until, _) = crate::session::clock(io).await?;
        if ObservationBounds::new(&selected.metadata.observed_at, &until).is_none()
            || before.connection_generation() != io.connection_generation()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target: before.activity.database.clone().into(),
            partition: before.source_partition()?,
            observed_from: before.activity.at.clone(),
            observed_until: until,
            database_writable: before.activity.writable,
        };
        let origin = TableMemoryOrigin { context, target: self.target.clone(), metadata: selected.metadata.clone() };
        self.original = Some((before, selected, origin.context.observed_until.clone()));
        Ok(TableMemoryFrame { origin, point })
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let (before, selected, until) = self.original.as_ref().ok_or_else(invalid_data)?;
        let after_target = native::target(io, &self.target, native::permission(before.activity.major)).await?;
        if !selected.same_object_state(&after_target)
            || ObservationBounds::new(until, &after_target.metadata.observed_at).is_none()
        {
            return Ok(false);
        }
        let after = before.recheck(io, &self.host, self.port).await?;
        require_owner(&after, &self.target)?;
        Ok(before.same_source(&after)
            && before.completed(&after).is_ok()
            && ObservationBounds::new(&after_target.metadata.observed_at, &after.activity.at).is_some())
    }
}
