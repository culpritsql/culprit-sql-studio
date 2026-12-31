//! One held native database owner supplies acquisition and pressure admission; each source keeps its data semantics.
use crate::SqlServerVersion;
use crate::local_source::Context;
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, QueryIdGeneration};

/// SQL Server 2017. Microsoft repairs no older one, and a release that is newer than this build is read like the others.
const OLDEST_MAINTAINED: u32 = 14;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    AzureLogical,
    Boxed,
    ManagedInstance,
}

impl Profile {
    fn for_edition(edition: i64, major: u32) -> Result<Self> {
        let unsupported = || Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"));
        let server = SqlServerVersion::from_native(edition, major).map_err(|_| unsupported())?;
        let edition = server.engine_edition();
        // The profile only says who the database is and how busy it is. What a release lacks, each read asks the server.
        if edition.is_azure_database() {
            Ok(Self::AzureLogical)
        } else if edition.is_managed_instance() {
            Ok(Self::ManagedInstance)
        } else if server.is_boxed_since(OLDEST_MAINTAINED) {
            Ok(Self::Boxed)
        } else {
            Err(unsupported())
        }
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
    pub fn writable(&self) -> Option<bool> {
        self.native.activity.writable
    }
    pub fn release(&self) -> (i64, u32) {
        (self.native.activity.edition, self.native.activity.major)
    }
    pub async fn admit<R: SqlServerSession>(&self, reader: &mut R) -> Result<()> {
        if self.connection_generation != reader.connection_generation() {
            return Err(CollectionStop::SourceChanged.error());
        }
        match self.profile {
            Profile::AzureLogical => crate::resources::reads::admission::admit_resources(reader).await,
            Profile::Boxed | Profile::ManagedInstance => {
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
            for version in [14, 15, 16, 17, 19] {
                assert!(matches!(Profile::for_edition(edition, version), Ok(Profile::Boxed)), "{edition} {version}");
            }
            for version in [12, 13] {
                assert!(Profile::for_edition(edition, version).is_err(), "{edition} {version}");
            }
        }
        assert!(Profile::for_edition(0, 16).is_err());
    }

    /// Without the right to see when its server started, a primary keeps its name and its place over a failover.
    #[tokio::test]
    async fn a_read_ends_on_the_server_where_it_started() {
        use crate::activity::reads::held::database_context::fixture::{epoch_fields, row};
        use crate::activity::reads::held::fixture::replace;
        use crate::{instance::fixture::azure_metadata, row::Val, session::scripted::FakeRead};
        let on = async |physical: &str| {
            let hidden = replace(&row(5), &epoch_fields(false));
            let hidden = replace(&hidden, &[("physical_incarnation", Val::Text(physical.into()))]);
            let mut io = FakeRead::new(vec![Ok(vec![azure_metadata()]), Ok(vec![hidden])]).with_generation(1);
            DatabaseAcquisition::read(&mut io, "fixture.invalid", 1433).await.unwrap()
        };
        let before = on("physical-before").await;
        assert!(before.completed(&on("physical-before").await).is_ok());
        let after = on("physical-after").await;
        assert_eq!(after.owner().unwrap(), before.owner().unwrap(), "both are saved as the same place");
        assert!(before.completed(&after).is_err());
    }
}
