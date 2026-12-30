//! Who answers for a database of Azure SQL Database. Its readable copies have the same rows, and Query Store, but each of
//! them is a server of its own, with its own sessions, memory and counters. So a copy says which one it is, and the
//! primary, of which there is only one, is the database itself.
use super::{GovernanceProjection, read_azure_detail};
use crate::activity::reads::IdentityDetail;
use crate::local_source::{Context, Detail, read_initial};
use crate::resources::log_rates::ConfiguredLogRateLimits;
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use culprit_model::{
    DatabaseIdentity, Result, UnplacedAnswer, UtcInstant, error::SourceRefusal, time::ObservationBounds,
};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};

#[derive(Clone)]
pub enum AzureDatabase {
    Primary { database: DatabaseIdentity, physical: String },
    Copy(Box<Context>),
}

/// The same server, whenever it was asked.
impl PartialEq for AzureDatabase {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Primary { database, physical }, Self::Primary { database: other, physical: incarnation }) => {
                database == other && physical == incarnation
            }
            (Self::Copy(before), Self::Copy(after)) => before.same_observed_source(after),
            _ => false,
        }
    }
}

impl AzureDatabase {
    pub async fn read(reader: &mut impl SqlServerSession, host: &str, port: u16) -> Result<Self> {
        Ok(Self::read_detail(reader, host, port, GovernanceProjection::Identity).await?.0)
    }

    pub async fn read_detail(
        reader: &mut impl SqlServerSession,
        host: &str,
        port: u16,
        detail: GovernanceProjection,
    ) -> Result<(Self, Result<Option<ConfiguredLogRateLimits>>)> {
        let read = Self::observe(reader, host, port, detail).await?;
        if let Self::Copy(context) = &read.0 {
            context.require_database()?;
        }
        Ok(read)
    }

    /// A copy may leave out which one it is. That is enough only for a history whose rows are the database's.
    pub(crate) async fn observe(
        reader: &mut impl SqlServerSession,
        host: &str,
        port: u16,
        detail: GovernanceProjection,
    ) -> Result<(Self, Result<Option<ConfiguredLogRateLimits>>)> {
        let read = read_azure_detail(reader, detail).await?;
        // The first question opens the connection, so it has no number before.
        let generation = reader.connection_generation();
        let (database, physical) = read.context.history_identity(host, port)?;
        let owner = match read.context.writable {
            Some(true) => Self::Primary { database, physical },
            Some(false) => {
                let copy = copy_of(&database, &physical, generation, reader, host, port).await?;
                Self::Copy(Box::new(copy))
            }
            None => return Err(SourceRefusal::hidden_server(&UnplacedAnswer::new("Updateability", None)).into_error()),
        };
        Ok((owner, read.configured_log_rates))
    }

    /// What answers now, over the same connection. `is_confirmed_by` says whether it is the same one.
    pub async fn recheck(&self, reader: &mut impl SqlServerSession, host: &str, port: u16) -> Result<Self> {
        match self {
            Self::Primary { .. } => Self::read(reader, host, port).await,
            Self::Copy(before) => {
                before.check_transport(reader.connection_generation())?;
                let after = before.recheck(reader, host, port).await?;
                before.check_transport(reader.connection_generation())?;
                Ok(Self::Copy(Box::new(after)))
            }
        }
    }

    pub fn is_confirmed_by(&self, after: &Self, observed_until: &str) -> bool {
        self == after
            && match after {
                Self::Primary { .. } => true,
                Self::Copy(after) => ObservationBounds::new(observed_until, &after.activity.at).is_some(),
            }
    }

    pub fn accepts_observation_bounds(&self, from: &str, until: &str) -> bool {
        match self {
            Self::Primary { .. } => true,
            Self::Copy(context) => {
                ObservationBounds::new(&context.activity.at, from).is_some()
                    && ObservationBounds::new(from, until).is_some()
            }
        }
    }

    pub fn database(&self) -> &DatabaseIdentity {
        match self {
            Self::Primary { database, .. } => database,
            Self::Copy(context) => &context.activity.database,
        }
    }

    pub fn physical(&self) -> Result<&str> {
        match self {
            Self::Primary { physical, .. } => Ok(physical),
            Self::Copy(context) => context.physical_database.as_deref().ok_or_else(invalid_data),
        }
    }

    pub fn is_writable(&self) -> bool {
        matches!(self, Self::Primary { .. })
    }

    pub fn partition(&self) -> Result<SourcePartition> {
        match self {
            Self::Primary { .. } => Ok(SourcePartition::Target),
            Self::Copy(context) => context.source_partition(),
        }
    }

    /// When the process of a copy started. Nobody asks the primary.
    pub fn server_started_at(&self) -> Option<UtcInstant> {
        match self {
            Self::Primary { .. } => None,
            Self::Copy(context) => context.server_started_at(),
        }
    }

    /// What a read says about its owner that later reads go on from. So a copy has to show which run of its server answered.
    pub fn read_context(&self, from: &str, until: &str) -> Result<NativeReadContext> {
        if let Self::Copy(context) = self {
            context.require_run()?;
        }
        Ok(self.context_of_one_read(from, until)?.0)
    }

    /// For a read that needs its server for its own time only, with what the server hides about itself.
    pub fn context_of_one_read(&self, from: &str, until: &str) -> Result<(NativeReadContext, Option<UnplacedAnswer>)> {
        let hidden = match self {
            Self::Primary { .. } => None,
            Self::Copy(context) => context.unplaced(),
        };
        let context = NativeReadContext {
            target: self.database().clone().into(),
            partition: self.partition()?,
            observed_from: from.to_owned(),
            observed_until: until.to_owned(),
            database_writable: Some(self.is_writable()),
        };
        context.is_valid().then_some((context, hidden)).ok_or_else(invalid_data)
    }
}

/// The server that the connection reached. It has to be the copy that gave the first answer, over the connection
/// `generation`.
pub(crate) async fn copy_of(
    database: &DatabaseIdentity,
    physical: &str,
    generation: Option<u64>,
    reader: &mut impl SqlServerSession,
    host: &str,
    port: u16,
) -> Result<Context> {
    let (context, _) = read_initial(reader, host, port, IdentityDetail::AzureDatabase, Detail::Authority).await?;
    if reader.connection_generation() != generation
        || context.activity.database != *database
        || context.physical_database.as_deref() != Some(physical)
        || context.activity.writable != Some(false)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    context.check_transport(generation)?;
    Ok(context)
}

#[cfg(test)]
mod tests;
