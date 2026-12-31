//! An explicitly selected native pool configuration point; no numeric ResourceGovernor identity is inferred.
pub mod capture;
use super::*;
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::catalog::settings::{SettingRow, SettingsCatalog};
use crate::database_identity::azure::copy_of;
use crate::dataset::PlainSubject;
use crate::query_store::options::OptionNature;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{Cost, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, WithoutRights};
use crate::resources::pool::settings::{MSSQL_POOL_SETTING_NAMES, MssqlPoolSettingsMembership, MssqlPoolSettingsPoint};
use crate::resources::pool::settings::{MSSQL_POOL_SETTINGS_SOURCE, bounded_budget};
use crate::resources::pool::settings::{
    decode_pool_setting_value, pool_settings_membership_error, supports_pool_settings_layout,
};
use crate::resources::pool::{SETTINGS_LAYOUT_SQL, pool_current_settings_query, pool_settings_membership_query};
use crate::rights;
use crate::row::integer;
use crate::safety::{Admission, DeclaredSql, Owner};
use culprit_model::time::ObservationBounds;
use culprit_model::{Error, ErrorCode, coverage::UnplacedAnswer, error::SourceRefusal};
use culprit_protocol::{
    CollectionSubject, CollectionTarget, DatasetFields, RecipePurpose, SourcePartition, recipes::RecipeSubject,
};

/// How much of an elastic pool one database may use.
pub struct PoolSettings;

impl DeclaredRecipe for PoolSettings {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.resource-pool-settings"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(culprit_model::SharedResourceKind::Pool)],
        editions: &[crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(bounded_budget),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::PoolMember]),
            statements: |_, _| Ok(vec![SETTINGS_LAYOUT_SQL.to_owned(), pool_current_settings_query()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        use crate::plan_cache::reads::cache_entry_memory::fixture::AT;
        vec![vec![
            (&[SETTINGS_LAYOUT_SQL], super::fixture::settings_layout()),
            (&["@culprit_membership_visibility", "g.pool_max_io"], vec![super::fixture::settings_point(AT)]),
            (&["@culprit_membership_visibility"], vec![super::fixture::settings_member(AT)]),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "max_cpu", "value": "80", "scope": "pool" })
    }
}

impl OwnRead for PoolSettings {
    const SELECTS: Selects = Selects::Source(DatasetFields::Settings, MSSQL_POOL_SETTINGS_SOURCE);
    const SOURCES: &'static [&'static str] = &[MSSQL_POOL_SETTINGS_SOURCE];
    const READER: Reader = Reader::PoolSettings;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

/// One original native database route with optional, independently observed elastic membership.
#[derive(Clone, PartialEq)]
pub struct Context {
    pub target: CollectionTarget,
    database: crate::database_identity::DatabaseAuthority,
    database_identity: culprit_model::DatabaseIdentity,
    membership: Membership,
    elastic_pool_error: Option<ErrorCode>,
    observed_at: String,
    pub partition: SourcePartition,
    /// The connection to a readable copy.
    generation: Option<u64>,
    /// What a readable copy didn't say about its process.
    hidden: Option<UnplacedAnswer>,
}
impl Context {
    pub async fn read(
        reader: &mut impl SqlServerSession,
        subject: &CollectionSubject,
        host: &str,
        port: u16,
    ) -> Result<Self> {
        let generation = reader.connection_generation();
        let row = one(reader, &pool_settings_membership_query()).await?;
        let (membership, observed_at) = decode_membership(&row)?;
        let database = crate::database_identity::DatabaseAuthority::from_governance(&row)?;
        let elastic_pool_error = pool_settings_membership_error(&row)?;
        let target = match subject {
            CollectionSubject::Database => database.identity(host, port).into(),
            CollectionSubject::Shared { resource }
                if elastic_pool_error.is_none()
                    && membership.pool.as_ref().is_some_and(|pool| &pool.identity == resource) =>
            {
                CollectionTarget::Shared(resource.clone())
            }
            _ => return Err(CollectionStop::SourceChanged.error()),
        };
        let database_identity = database.identity(host, port);
        let mut context = Self {
            target,
            database,
            database_identity,
            membership,
            elastic_pool_error,
            observed_at,
            partition: SourcePartition::Target,
            generation: None,
            hidden: None,
        };
        if !context.membership.writable {
            context.generation = generation;
            context.place_copy(reader, host, port).await?;
        }
        if !context.settings_membership(None).matches_target(&context.target) {
            return Err(invalid_data());
        }
        Ok(context)
    }
    /// Which of the copies answered. Its share of the pool can be another one than the primary's.
    async fn place_copy(&mut self, reader: &mut impl SqlServerSession, host: &str, port: u16) -> Result<()> {
        let (_, physical) = self.database.history_identity(host, port)?;
        let copy = copy_of(&self.database_identity, &physical, self.generation, reader, host, port).await?;
        self.hidden = copy.unplaced();
        self.partition = match (&self.target, &self.hidden) {
            (CollectionTarget::Shared(_), Some(hidden)) => {
                return Err(SourceRefusal::hidden_server(hidden).into_error());
            }
            (CollectionTarget::Shared(pool), None) => copy.partition_of_pool(pool)?,
            _ => {
                copy.require_database()?;
                copy.source_partition()?
            }
        };
        Ok(())
    }
    fn check_transport(&self, reader: &impl SqlServerSession) -> Result<()> {
        if self.generation.is_some() && self.generation != reader.connection_generation() {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    pub fn settings_membership(&self, point: Option<MssqlPoolSettingsPoint>) -> MssqlPoolSettingsMembership {
        // The database target's route is retained at initial acquisition; shared targets use that same route.
        MssqlPoolSettingsMembership {
            database: self.database_identity.clone(),
            elastic_pool: self.membership.pool.as_ref().map(|pool| pool.identity.clone()),
            elastic_pool_error: self.elastic_pool_error,
            member: self.membership.route.clone(),
            member_observed_at: self.observed_at.clone(),
            database_writable: self.membership.writable,
            partition: self.partition.clone(),
            point,
        }
    }
    pub async fn recheck(&self, reader: &mut impl SqlServerSession) -> Result<Self> {
        let row = one(reader, &pool_settings_membership_query()).await?;
        self.check_transport(reader)?;
        let observed_at = self.confirm_row(&row)?;
        let mut after = self.clone();
        after.observed_at = observed_at;
        Ok(after)
    }
    pub fn confirmed_by(&self, after: &Self, observed_until: &str) -> bool {
        self.target == after.target
            && self.partition == after.partition
            && self.database == after.database
            && self.database_identity == after.database_identity
            && self.membership == after.membership
            && self.elastic_pool_error == after.elastic_pool_error
            && ObservationBounds::new(observed_until, &after.observed_at).is_some()
    }
    fn confirm_row(&self, row: &NativeRow) -> Result<String> {
        let (membership, at) = decode_membership(row)?;
        if membership != self.membership
            || pool_settings_membership_error(row)? != self.elastic_pool_error
            || crate::database_identity::DatabaseAuthority::from_governance(row)? != self.database
            || ObservationBounds::new(&self.observed_at, &at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(at)
    }
}

pub struct Read {
    pub values: Vec<SettingRow>,
    pub point: MssqlPoolSettingsPoint,
}

pub async fn read(reader: &mut impl SqlServerSession, owner: &Context, limit: usize) -> Result<Read> {
    if limit < MSSQL_POOL_SETTING_NAMES.len() {
        return Err(CollectionStop::RowLimit.error());
    }
    let rows = reader
        .query(SETTINGS_LAYOUT_SQL, vec![], MSSQL_POOL_SETTING_NAMES.len() + 1)
        .await
        .map_err(crate::session::ReadError::into_error)?;
    if !supports_pool_settings_layout(rows.iter())? {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let row = one(reader, &pool_current_settings_query()).await?;
    owner.check_transport(reader)?;
    let at = owner.confirm_row(&row)?;
    let database_id = integer(&row, "database_id")?;
    if database_id <= 0 || database_id != integer(&row, "selected_database_id")? {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point = MssqlPoolSettingsPoint { database_id: crate::row::narrow(database_id)?, observed_at: at };
    let values = MSSQL_POOL_SETTING_NAMES.into_iter().map(|name| decode(&row, name)).collect::<Result<Vec<_>>>()?;
    Ok(Read { values, point })
}

fn decode(row: &NativeRow, name: &str) -> Result<SettingRow> {
    let value = decode_pool_setting_value(row, name)?;
    let value = SettingRow::new(SettingsCatalog::Pool, name.into(), OptionNature::Configuration, value);
    if !value.is_valid() {
        return Err(invalid_data());
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
