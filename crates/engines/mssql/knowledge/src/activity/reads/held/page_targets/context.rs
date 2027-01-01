//! Page capability is separate from the shared native database authority.
use super::super::database_context::{Context, Detail};
use super::super::{ActivityFrame, ActivityReader, database_context};
use crate::instance;
use crate::local_source::instance_batch;
use crate::request_work::page_waits::{PageTargetIdentityBasis, PageWaitResolution, UnreadTasks};
use crate::row::boolean;
use crate::session::SqlServerSession;
use culprit_model::{NativeIdentity, ObservationBounds, Result, SourceFailure};
use culprit_protocol::{CollectionStop, SourcePartition};

#[derive(Clone, PartialEq, Eq)]
pub struct LookupContext {
    pub authority: Context,
    pub unavailable: Option<PageWaitResolution>,
    /// Why parallel tasks are missing. It says nothing about the database, and a read of one request asks for none.
    pub unread_tasks: Option<UnreadTasks>,
    /// Why those who have waited for long may be missing from a cut list.
    pub long_waits_failure: Option<SourceFailure>,
    pub shared: Option<super::shared_tempdb::Context>,
    pub shared_requested: bool,
    pub shared_only: bool,
    page_info_available: bool,
}
impl LookupContext {
    pub fn supports_primary_tempdb_file(&self) -> bool {
        crate::platform::BOXED_EDITIONS.contains(&self.authority.activity.edition)
            && self.authority.activity.major >= 15
            && self.page_info_available
            && self.authority.is_qualified()
            && self.authority.connection_generation().is_some()
            && self.unavailable().is_none()
    }
    pub fn matches_initial(&self, frame: &ActivityFrame) -> bool {
        self.authority.matches_frame(&frame.context)
    }
    pub fn same_source(&self, other: &Self) -> bool {
        self.authority.same_database(&other.authority)
            && self.unavailable == other.unavailable
            && self.same_shared_source(other)
    }
    pub fn same_observed_source(&self, other: &Self) -> bool {
        self.authority.same_observed_source(&other.authority)
            && self.unavailable == other.unavailable
            && self.same_shared_source(other)
    }
    fn same_shared_source(&self, other: &Self) -> bool {
        match (&self.shared, &other.shared) {
            (None, None) => true,
            (Some(before), Some(after)) => before.same_source(after),
            _ => false,
        }
    }
    pub fn database_identity(&self, address: super::PageAddress) -> Result<(PageTargetIdentityBasis, NativeIdentity)> {
        if let Some(shared) = self.shared_for(address) {
            return Ok((PageTargetIdentityBasis::LocalDatabaseFileEpoch, shared.database_identity()?));
        }
        let basis = if self.authority.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            PageTargetIdentityBasis::DatabaseIncarnation
        } else {
            PageTargetIdentityBasis::LocalDatabaseFileEpoch
        };
        Ok((basis, self.authority.kept_identity()?))
    }
    pub fn capture_context(&self) -> Result<super::ActivityContext> {
        self.authority.capture_context()
    }
    /// Whose answer it is, if the question was about a whole server. An older one doesn't say what a page of tempdb belongs
    /// to, and the answer is still about all of it.
    pub fn server(&self) -> Option<&instance::Context> {
        self.authority.instance.as_ref().filter(|_| self.shared_only)
    }
    pub fn unavailable(&self) -> Option<PageWaitResolution> {
        self.unavailable
            .or_else(|| self.authority.require_database().is_err().then_some(PageWaitResolution::UnverifiedSource))
    }
    pub fn shared_for(&self, address: super::PageAddress) -> Option<&super::shared_tempdb::Context> {
        self.shared.as_ref().filter(|_| super::shared_tempdb::Context::accepts(address))
    }
    pub fn accepts(&self, address: super::PageAddress) -> bool {
        (self.shared_requested && super::shared_tempdb::Context::accepts(address))
            || (!self.shared_only && address.database == self.authority.database_id)
    }
    /// Only the catalog of the connected database is at hand, so only its tables have a name in an answer about a server.
    pub fn is_connected_to(&self, address: super::PageAddress) -> bool {
        address.database == self.authority.database_id
    }
    /// Why nobody can read a page of any database. Whether the login may do it, SQL Server decides for each database.
    pub fn unavailable_elsewhere(&self) -> Option<PageWaitResolution> {
        self.unavailable.filter(|reason| *reason == PageWaitResolution::Unsupported)
    }
    pub fn unavailable_for(&self, address: super::PageAddress) -> Option<PageWaitResolution> {
        if self.shared_requested && super::shared_tempdb::Context::accepts(address) {
            return self.unavailable_elsewhere().or_else(|| {
                self.shared.as_ref().map_or(Some(PageWaitResolution::UnverifiedSource), |shared| shared.unavailable())
            });
        }
        self.unavailable()
    }
    pub fn observed_until(&self) -> &str {
        let at = self.authority.activity.at.as_str();
        let shared = self.shared.as_ref().map(|shared| shared.observed_until());
        shared.filter(|shared| ObservationBounds::new(at, shared).is_some()).unwrap_or(at)
    }
}

pub async fn initial<R: SqlServerSession>(reader: &mut ActivityReader<R>) -> Result<LookupContext> {
    let (authority, row) = database_context::read_initial(reader, Detail::PageLookup).await?;
    qualify(authority, &row)
}
/// The pages of a whole server. An older one can't name them, and still says who waits for which one.
pub async fn initial_of_a_server<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    resource: &culprit_model::SharedResourceIdentity,
) -> Result<LookupContext> {
    let (authority, row) = database_context::read_initial(reader, Detail::PageLookup).await?;
    let activity = &authority.activity;
    if supports_page_info(activity.edition, activity.major, boolean(&row, "page_info_available")?) {
        return shared_context(reader, resource, authority, row).await;
    }
    authority.require_server()?;
    if authority.source_instance().as_ref() != Some(resource) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(LookupContext { shared_requested: true, shared_only: true, ..qualify(authority, &row)? })
}
pub async fn initial_shared<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    resource: &culprit_model::SharedResourceIdentity,
) -> Result<LookupContext> {
    let (authority, row) = database_context::read_initial(reader, Detail::PageLookup).await?;
    shared_context(reader, resource, authority, row).await
}
pub async fn initial_shared_focus<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    resource: &culprit_model::SharedResourceIdentity,
    expected: &SourcePartition,
) -> Result<LookupContext> {
    let (authority, row) = database_context::read_initial(reader, Detail::PageLookup).await?;
    authority.require_server()?;
    let instance = authority.instance.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
    if instance.partition()? != *expected {
        return Err(CollectionStop::SourceChanged.error());
    }
    shared_context(reader, resource, authority, row).await
}
async fn shared_context<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    resource: &culprit_model::SharedResourceIdentity,
    authority: Context,
    row: crate::row::NativeRow,
) -> Result<LookupContext> {
    let shared = super::shared_tempdb::Context::initial(
        &mut reader.io,
        &authority,
        resource,
        boolean(&row, "page_info_available")?,
    )
    .await?;
    let mut context = qualify(authority, &row)?;
    context.shared = Some(shared);
    context.shared_requested = true;
    context.shared_only = true;
    Ok(context)
}
pub async fn initial_scan<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    include_shared: bool,
) -> Result<LookupContext> {
    let mut context = initial(reader).await?;
    context.shared_requested = include_shared;
    if include_shared
        && context.authority.is_qualified()
        && context.authority.instance.is_some()
        && supports_page_info(
            context.authority.activity.edition,
            context.authority.activity.major,
            context.page_info_available,
        )
        && let Some(resource) = context.authority.source_instance()
    {
        context.shared = Some(
            super::shared_tempdb::Context::initial(
                &mut reader.io,
                &context.authority,
                &resource,
                context.page_info_available,
            )
            .await?,
        );
    }
    Ok(context)
}
pub async fn read<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    initial: &LookupContext,
) -> Result<LookupContext> {
    // The right can also go while the read runs.
    let refused = |error| initial.authority.refused(error);
    let ((authority, row), shared) = match (&initial.shared, &initial.authority.instance) {
        (Some(shared), _) => {
            let (proof, checked) = shared.recheck(reader).await.map_err(refused)?;
            (proof, Some(checked))
        }
        (None, Some(_)) => {
            let (host, port) = (&reader.host, reader.port);
            let proof = instance_batch::recheck(&mut reader.io, host, port, Detail::PageLookup).await;
            (proof.map_err(refused)?, None)
        }
        (None, None) => (database_context::read_again(reader, &initial.authority, Detail::PageLookup).await?, None),
    };
    let mut context = qualify(authority, &row)?;
    context.shared = shared;
    context.shared_requested = initial.shared_requested;
    context.shared_only = initial.shared_only;
    Ok(context)
}
fn qualify(authority: Context, row: &crate::row::NativeRow) -> Result<LookupContext> {
    if !authority.database_wide {
        return Err(super::super::ActivityContext::visibility_error(row, &authority.activity)?);
    }
    let page_info_available = boolean(row, "page_info_available")?;
    let unavailable = if !supports_page_info(authority.activity.edition, authority.activity.major, page_info_available)
    {
        Some(PageWaitResolution::Unsupported)
    } else if let Some(failure) = &authority.qualification_error {
        Some(super::error_resolution(failure.code()))
    } else if !boolean(row, "page_permission")? {
        Some(PageWaitResolution::PermissionDenied)
    } else {
        None
    };
    Ok(LookupContext {
        authority,
        unavailable,
        unread_tasks: None,
        long_waits_failure: None,
        shared: None,
        shared_requested: false,
        shared_only: false,
        page_info_available,
    })
}

pub use crate::activity::supports_page_info;
