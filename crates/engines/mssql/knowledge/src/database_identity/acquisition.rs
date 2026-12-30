//! One held native database owner supplies acquisition and pressure admission; each source keeps its data semantics.
use crate::local_source::Context;
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, QueryIdGeneration};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    AzureLogical,
    BoxedSql2022,
    ManagedInstance,
}

impl Profile {
    fn for_edition(edition: i64, major: u32) -> Result<Self> {
        let profile = match (edition, major) {
            (crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE, _) => Self::AzureLogical,
            (edition, 16) if crate::platform::BOXED_EDITIONS.contains(&edition) => Self::BoxedSql2022,
            // Managed version numbers do not establish a boxed engine's compatibility level. Optional Query Store
            // fields remain source-observed. This profile only establishes acquisition authority.
            (crate::platform::ENGINE_EDITION_MANAGED_INSTANCE, _) => Self::ManagedInstance,
            // Other boxed native versions retain their separate compatibility boundary.
            _ => return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))),
        };

        Ok(profile)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DatabaseAcquisition {
    profile: Profile,
    native: Box<Context>,
    connection_generation: Option<u64>,
}
impl DatabaseAcquisition {
    pub async fn read<R: SqlServerSession>(reader: &mut R, host: &str, port: u16) -> Result<Self> {
        let context = Context::read(reader, host, port).await?;
        Self::observed(context, reader.connection_generation())
    }
    /// Catalogs keep their native local DB owner, not Query Store's logical population namespace.
    pub async fn read_catalog<R: SqlServerSession>(
        reader: &mut R,
        host: &str,
        port: u16,
        edition: i64,
    ) -> Result<Self> {
        let generation = reader.connection_generation();
        let acquisition = Self::read(reader, host, port).await?;
        if acquisition.edition() != edition || acquisition.connection_generation != generation {
            return Err(CollectionStop::SourceChanged.error());
        }
        if generation.is_none_or(|generation| generation == 0) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        Ok(acquisition)
    }
    pub fn database_wide(&self) -> bool {
        self.native.database_wide
    }
    pub fn database_id(&self) -> u32 {
        self.native.database_id
    }
    pub fn require_database_id(&self, database_id: u32) -> Result<()> {
        crate::catalog::CatalogScope::from_database_id(self.native.database_id).require_database(database_id)
    }
    fn observed(context: Context, connection_generation: Option<u64>) -> Result<Self> {
        let profile = Profile::for_edition(context.activity.edition, context.activity.major)?;
        context.require_database()?;
        let owner = context.database_read(&context.activity.at)?;
        if !owner.names_its_database() || owner.database_writable.is_none() {
            return Err(invalid_data());
        }
        Ok(Self { profile, native: Box::new(context), connection_generation })
    }
    pub fn owner(&self) -> Result<NativeReadContext> {
        self.native.database_read(&self.native.activity.at)
    }
    /// What the server hides about itself, for an approval that has to know the reason.
    pub fn unplaced(&self) -> Option<culprit_model::UnplacedAnswer> {
        self.native.unplaced()
    }
    pub fn query_id_generation(&self) -> Result<QueryIdGeneration> {
        crate::query_store::identity::query_id_generation(&self.native)
    }
    pub fn target(&self) -> CollectionTarget {
        self.native.activity.database.clone().into()
    }
    pub fn edition(&self) -> i64 {
        self.native.activity.edition
    }
    pub async fn admit<R: SqlServerSession>(&self, reader: &mut R) -> Result<()> {
        if self.connection_generation != reader.connection_generation() {
            return Err(CollectionStop::SourceChanged.error());
        }
        match self.profile {
            Profile::AzureLogical => crate::resources::reads::admission::admit_resources(reader).await,
            Profile::BoxedSql2022 | Profile::ManagedInstance => {
                crate::resources::reads::instance_admission::admit_instance_resources(reader).await
            }
        }
        .map_err(ReadError::into_error)
    }
    pub async fn recheck<R: SqlServerSession>(&self, reader: &mut R, host: &str, port: u16) -> Result<Self> {
        if self.connection_generation != reader.connection_generation() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let after = self.native.recheck(reader, host, port).await?;
        let value = Self::observed(after, reader.connection_generation())?;
        if self.profile != value.profile
            || self.connection_generation != value.connection_generation
            || !self.native.same_observed_source(&value.native)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(value)
    }
    pub fn completed(&self, after: &Self) -> Result<NativeReadContext> {
        let original = self.owner()?;
        if self.profile != after.profile
            || self.connection_generation != after.connection_generation
            || !after.owner()?.follows_database_read(&original)
            || !self.native.same_server_for_database(&after.native)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let completed = self.native.database_read(&after.native.activity.at)?;
        if !completed.completes_database_read(&original) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_engine_versions_do_not_select_a_boxed_profile() {
        for version in [12, 16, 19] {
            assert!(matches!(Profile::for_edition(8, version), Ok(Profile::ManagedInstance)));
            assert!(matches!(Profile::for_edition(5, version), Ok(Profile::AzureLogical)));
        }
        for edition in 2..=4 {
            assert!(matches!(Profile::for_edition(edition, 16), Ok(Profile::BoxedSql2022)));
            assert!(Profile::for_edition(edition, 12).is_err());
            assert!(Profile::for_edition(edition, 19).is_err());
        }
        assert!(Profile::for_edition(0, 16).is_err());
    }
}
