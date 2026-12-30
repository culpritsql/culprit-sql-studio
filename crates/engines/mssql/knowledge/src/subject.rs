//! Native subject resolution is shared by current-state capture and its final consistency check.
pub mod observation;
use crate::database_identity::acquisition::DatabaseAcquisition;
use crate::database_identity::profile;
use crate::resources::log_rates::ConfiguredLogRateLimits;
use crate::resources::reads::history::pool;
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use crate::{instance, local_source};
use culprit_model::time::ObservationBounds;
use culprit_model::{
    DatabaseIdentity, Error, ErrorCode, Result, SharedResourceKind, UtcInstant, error::SourceRefusal, i18n::CatalogKey,
};
use culprit_protocol::{CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext, SourcePartition};

#[derive(Clone, PartialEq)]
pub enum Identity {
    Database { database: DatabaseIdentity, physical: String },
    LocalDatabase(Box<local_source::Context>),
    CatalogDatabase(Box<DatabaseAcquisition>),
    Instance(instance::Context),
    Pool(pool::Context),
    PoolServed(Box<pool::ServedPool>),
    PoolCurrent(Box<pool::CurrentContext>),
    PoolNative(Box<pool::native::Context>),
}
impl Identity {
    pub fn target(&self) -> CollectionTarget {
        match self {
            Self::Database { database, .. } => database.clone().into(),
            Self::LocalDatabase(context) => context.activity.database.clone().into(),
            Self::CatalogDatabase(owner) => owner.target(),
            Self::Instance(context) => CollectionTarget::Shared(context.identity.clone()),
            Self::Pool(context) => CollectionTarget::Shared(context.identity.clone()),
            Self::PoolServed(pool) => pool.target(),
            Self::PoolCurrent(context) => CollectionTarget::Shared(context.point.pool.clone()),
            Self::PoolNative(context) => CollectionTarget::Shared(context.current.point.pool.clone()),
        }
    }
    /// The edition and the major version of the server.
    pub fn release(&self) -> (i64, u32) {
        match self {
            Self::Instance(context) => (context.engine_edition(), context.major),
            Self::LocalDatabase(context) => (context.activity.edition, context.activity.major),
            _ => (crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE, 12),
        }
    }
    pub fn partition(&self) -> Result<SourcePartition> {
        Ok(match self {
            Self::LocalDatabase(context) => context.source_partition()?,
            Self::CatalogDatabase(owner) => owner.owner()?.partition,
            Self::Instance(context) => SourcePartition::InstanceLocal {
                member: Some(context.identity.clone()),
                epoch: Some(context.capture_epoch()?),
            },
            Self::PoolServed(pool) => pool.partition(),
            Self::PoolNative(context) => context.partition(),
            Self::Database { .. } | Self::Pool(_) | Self::PoolCurrent(_) => SourcePartition::Target,
        })
    }
    /// When the process started that `partition` names. `None` for an owner that no process is known for.
    pub fn server_started_at(&self, read_at: &str) -> Option<UtcInstant> {
        match self {
            Self::LocalDatabase(context) => context.server_started_at(),
            Self::Instance(context) => local_source::process::started_at(read_at, context.ran_for_ms()),
            Self::PoolNative(context) => context.server_started_at(),
            Self::Database { .. }
            | Self::CatalogDatabase(_)
            | Self::Pool(_)
            | Self::PoolServed(_)
            | Self::PoolCurrent(_) => None,
        }
    }
    pub fn read_context(&self, from: &str, until: &str) -> Result<NativeReadContext> {
        let (from, writable) = match self {
            Self::LocalDatabase(owner) => (owner.activity.at.as_str(), owner.activity.writable),
            Self::Database { .. } => (from, Some(true)),
            Self::Instance(_) | Self::Pool(_) | Self::PoolServed(_) | Self::PoolCurrent(_) | Self::PoolNative(_) => {
                (from, None)
            }
            Self::CatalogDatabase(_) => return Err(CollectionStop::SourceChanged.error()),
        };
        let context = NativeReadContext {
            target: self.target(),
            partition: self.partition()?,
            observed_from: from.to_owned(),
            observed_until: until.to_owned(),
            database_writable: writable,
        };
        context.is_valid().then_some(context).ok_or_else(invalid_data)
    }
    pub async fn admit<R: SqlServerSession>(&self, reader: &mut R) -> Result<()> {
        match self {
            Self::CatalogDatabase(owner) => return owner.admit(reader).await,
            Self::LocalDatabase(_) => {
                crate::resources::reads::instance_admission::admit_instance_resources(reader).await
            }
            Self::Database { .. } => crate::resources::reads::admission::admit_resources(reader).await,
            Self::Pool(_) | Self::PoolServed(_) | Self::PoolCurrent(_) | Self::PoolNative(_) => {
                crate::resources::reads::admission::admit_pool_resources(reader).await
            }
            Self::Instance(_) => return Ok(()),
        }
        .map_err(crate::session::ReadError::into_error)
    }
    pub fn accepts_observation_bounds(&self, from: &str, until: &str) -> bool {
        match self {
            Self::PoolNative(context) => {
                ObservationBounds::new(&context.current.point.observed_at, from).is_some()
                    && ObservationBounds::new(from, until).is_some()
            }
            Self::CatalogDatabase(owner) => owner.owner().is_ok_and(|context| {
                ObservationBounds::new(&context.observed_from, from).is_some()
                    && ObservationBounds::new(from, until).is_some()
            }),
            Self::PoolCurrent(context) => {
                ObservationBounds::new(&context.point.observed_at, from).is_some()
                    && ObservationBounds::new(from, until).is_some()
            }
            Self::LocalDatabase(context) => {
                ObservationBounds::new(&context.activity.at, from).is_some()
                    && ObservationBounds::new(from, until).is_some()
            }
            _ => true,
        }
    }
    pub fn confirmed_by(&self, after: &Self, observed_until: &str) -> bool {
        match (self, after) {
            (Self::PoolNative(before), Self::PoolNative(after)) => before.confirms(after, observed_until),
            (Self::CatalogDatabase(before), Self::CatalogDatabase(after)) => {
                before.completed(after).is_ok_and(|context| {
                    context.database_writable == Some(true)
                        && ObservationBounds::new(observed_until, &context.observed_until).is_some()
                })
            }
            (Self::PoolCurrent(before), Self::PoolCurrent(after)) => before.confirms(after, observed_until),
            (Self::LocalDatabase(original), Self::LocalDatabase(after)) => {
                require_local_database(after).is_ok()
                    && original.same_source(after)
                    && original.completed(after).is_ok()
                    && ObservationBounds::new(observed_until, &after.activity.at).is_some()
            }
            _ => self == after,
        }
    }
    /// Preserve the already-paid instance observation clock for profiles requiring a final UTC boundary.
    pub async fn recheck_clock<R: SqlServerSession>(
        &self,
        reader: &mut R,
        host: &str,
        port: u16,
    ) -> Result<(Self, Option<String>)> {
        if matches!(self, Self::Instance(_)) {
            let (identity, at) = instance::read(reader).await?;
            return Ok((Self::Instance(identity), Some(at)));
        }
        self.recheck(reader, host, port).await.map(|identity| (identity, None))
    }
    pub async fn recheck<R: SqlServerSession>(&self, reader: &mut R, host: &str, port: u16) -> Result<Self> {
        match self {
            Self::CatalogDatabase(original) => {
                Ok(Self::CatalogDatabase(Box::new(original.recheck(reader, host, port).await?)))
            }
            Self::PoolCurrent(original) => Ok(Self::PoolCurrent(Box::new(original.recheck(reader).await?))),
            Self::PoolServed(original) => Ok(Self::PoolServed(Box::new(original.recheck(reader).await?))),
            Self::PoolNative(original) => Ok(Self::PoolNative(Box::new(original.recheck(reader).await?))),
            Self::Database { .. } => {
                let (database, physical) = profile::identity(reader, host, port).await?;
                Ok(Self::Database { database, physical })
            }
            Self::LocalDatabase(original) => {
                Ok(Self::LocalDatabase(Box::new(original.recheck(reader, host, port).await?)))
            }
            Self::Instance(_) => Ok(Self::Instance(instance::read(reader).await?.0)),
            Self::Pool(_) => Ok(Self::Pool(
                pool::identity(reader).await?.0.pool.ok_or_else(|| CollectionStop::SourceChanged.error())?,
            )),
        }
    }
}

#[derive(Clone, Copy)]
pub enum DatabaseAuthority {
    /// A database of Azure SQL. The text says where the answer is on another server.
    AzureOnly(CatalogKey<'static>),
    LocalDatabase,
    LocalFiles,
    Catalog,
}
impl DatabaseAuthority {
    pub async fn read<R: SqlServerSession>(
        self,
        reader: &mut R,
        host: &str,
        port: u16,
        detail: crate::database_identity::GovernanceProjection,
    ) -> Result<SubjectRead> {
        let profile = match self {
            Self::AzureOnly(elsewhere) => {
                let azure = [crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE];
                profile::offered_profile(reader, detail, &azure, SourceRefusal::offered_elsewhere(elsewhere)).await?
            }
            Self::LocalDatabase | Self::LocalFiles | Self::Catalog => profile::observed_profile(reader, detail).await?,
        };
        if profile.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            if matches!(self, Self::Catalog) {
                let owner = DatabaseAcquisition::read_catalog(reader, host, port, profile.edition).await?;
                if owner.owner()?.database_writable != Some(true) {
                    return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
                }
                return Ok(SubjectRead {
                    identity: Identity::CatalogDatabase(Box::new(owner)),
                    configured_log_rates: Ok(None),
                });
            }
            let generation = reader.connection_generation();
            let context = local_source::Context::read(reader, host, port).await?;
            if matches!(self, Self::LocalDatabase) && context.activity.writable != Some(true) {
                return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
            }
            require_local_database(&context)?;
            if generation != context.connection_generation() || profile.edition != context.activity.edition {
                return Err(CollectionStop::SourceChanged.error());
            }
            return Ok(SubjectRead {
                identity: Identity::LocalDatabase(Box::new(context)),
                configured_log_rates: Ok(None),
            });
        }
        // Keep Azure's original GUID, physical incarnation and primary-role resolver. The profile
        // probe above replaces no authority and the local branch cannot supply a missing Azure GUID.
        let projection = if profile.configured_log_rates.as_ref().is_ok_and(|available| *available) {
            detail
        } else {
            crate::database_identity::GovernanceProjection::Identity
        };
        let read = profile::identity_detail(reader, host, port, projection).await?;
        Ok(SubjectRead {
            identity: Identity::Database { database: read.database, physical: read.physical_incarnation },
            configured_log_rates: match profile.configured_log_rates {
                Ok(_) => read.configured_log_rates,
                Err(error) => Err(error),
            },
        })
    }
}

fn require_local_database(context: &local_source::Context) -> Result<()> {
    context.require_server()?;
    if !matches!(context.source_instance(), Some(member) if member.kind == SharedResourceKind::Instance) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !context.is_qualified() || context.connection_generation().is_none_or(|generation| generation == 0) {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}

pub fn is_shared(subject: &CollectionSubject) -> Result<bool> {
    match subject {
        CollectionSubject::Database => Ok(false),
        CollectionSubject::Shared { resource }
            if resource.engine == crate::ID
                && matches!(resource.kind, SharedResourceKind::Instance | SharedResourceKind::Pool) =>
        {
            Ok(true)
        }
        _ => Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))),
    }
}

pub struct SubjectRead {
    pub identity: Identity,
    pub configured_log_rates: Result<Option<ConfiguredLogRateLimits>>,
}

pub async fn read_detail<R: SqlServerSession>(
    reader: &mut R,
    subject: &CollectionSubject,
    host: &str,
    port: u16,
    detail: crate::database_identity::GovernanceProjection,
    database_authority: DatabaseAuthority,
) -> Result<SubjectRead> {
    is_shared(subject)?;
    let mut configured_log_rates = Ok(None);
    let identity = match subject {
        CollectionSubject::Database => {
            let read = database_authority.read(reader, host, port, detail).await?;
            configured_log_rates = read.configured_log_rates;
            read.identity
        }
        CollectionSubject::Shared { resource } if resource.kind == SharedResourceKind::Instance => {
            Identity::Instance(instance::read(reader).await?.0)
        }
        CollectionSubject::Shared { resource } if resource.kind == SharedResourceKind::Pool => {
            profile::ensure_supported(reader).await?;
            Identity::PoolServed(Box::new(pool::ServedPool::read(reader).await?))
        }
        _ => return Err(invalid_data()),
    };
    if !subject.accepts(&identity.target()) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(SubjectRead { identity, configured_log_rates })
}

#[cfg(test)]
mod tests;
