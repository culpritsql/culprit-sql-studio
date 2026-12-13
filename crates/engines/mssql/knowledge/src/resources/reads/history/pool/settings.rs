//! An explicitly selected native pool configuration point; no numeric ResourceGovernor identity is inferred.
pub mod capture;
use super::*;
use crate::catalog::settings::{SettingRow, SettingsCatalog};
use crate::query_store::options::OptionNature;
use crate::resources::pool::settings::{MSSQL_POOL_SETTING_NAMES, MssqlPoolSettingsMembership, MssqlPoolSettingsPoint};
use crate::resources::pool::settings::{
    decode_pool_setting_value, pool_settings_membership_error, supports_pool_settings_layout,
};
use crate::resources::pool::{SETTINGS_LAYOUT_SQL, pool_current_settings_query, pool_settings_membership_query};
use crate::row::integer;
use culprit_model::time::ObservationBounds;
use culprit_model::{Error, ErrorCode};
use culprit_protocol::{CollectionSubject, CollectionTarget};

/// One original native database route with optional, independently observed elastic membership.
#[derive(Clone, PartialEq)]
pub struct Context {
    pub target: CollectionTarget,
    database: crate::database_identity::DatabaseAuthority,
    database_identity: culprit_model::DatabaseIdentity,
    membership: Membership,
    elastic_pool_error: Option<ErrorCode>,
    observed_at: String,
}
impl Context {
    pub async fn read(
        reader: &mut impl SqlServerSession,
        subject: &CollectionSubject,
        host: &str,
        port: u16,
    ) -> Result<Self> {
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
        let context = Self { target, database, database_identity, membership, elastic_pool_error, observed_at };
        if !context.settings_membership(None).matches_target(&context.target) {
            return Err(invalid_data());
        }
        Ok(context)
    }
    pub fn settings_membership(&self, point: Option<MssqlPoolSettingsPoint>) -> MssqlPoolSettingsMembership {
        // The database target's route is retained at initial acquisition; shared targets use that same route.
        MssqlPoolSettingsMembership {
            database: self.database_identity.clone(),
            elastic_pool: self.membership.pool.as_ref().map(|pool| pool.identity.clone()),
            elastic_pool_error: self.elastic_pool_error,
            member: self.membership.route.clone(),
            member_observed_at: self.observed_at.clone(),
            database_writable: self.database.writable == Some(true),
            point,
        }
    }
    pub async fn recheck(&self, reader: &mut impl SqlServerSession) -> Result<Self> {
        let row = one(reader, &pool_settings_membership_query()).await?;
        let observed_at = self.confirm_row(&row)?;
        let mut after = self.clone();
        after.observed_at = observed_at;
        Ok(after)
    }
    pub fn confirmed_by(&self, after: &Self, observed_until: &str) -> bool {
        self.target == after.target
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
    let at = owner.confirm_row(&row)?;
    let database_id = integer(&row, "database_id")?;
    if database_id <= 0 || database_id != integer(&row, "selected_database_id")? {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point =
        MssqlPoolSettingsPoint { database_id: database_id.try_into().map_err(|_| invalid_data())?, observed_at: at };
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
