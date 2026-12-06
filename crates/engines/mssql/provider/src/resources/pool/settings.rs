//! An explicitly selected native pool configuration point; no numeric ResourceGovernor identity is inferred.
use super::*;
use crate::read::integer;
use culprit_core::{Error, ErrorCode, MeasurementScope, telemetry::*};
use culprit_mssql_knowledge::resources::pool::{
    SETTINGS_LAYOUT_SQL, pool_current_settings_query, pool_settings_membership_query,
    settings::{decode_pool_setting_value, pool_settings_membership_error, supports_pool_settings_layout},
};

/// One original native database route with optional, independently observed elastic membership.
#[derive(Clone, PartialEq)]
pub(crate) struct Context {
    pub(crate) target: CollectionTarget,
    database: culprit_mssql_knowledge::database_identity::DatabaseAuthority,
    database_identity: culprit_model::DatabaseIdentity,
    membership: Membership,
    elastic_pool_error: Option<ErrorCode>,
    observed_at: String,
}
impl Context {
    pub(crate) async fn read(
        reader: &mut impl NativeRead,
        subject: &CollectionSubject,
        host: &str,
        port: u16,
    ) -> Result<Self> {
        let row = one(reader, &pool_settings_membership_query()).await?;
        let (membership, observed_at) = decode_membership(&row)?;
        let database = culprit_mssql_knowledge::database_identity::DatabaseAuthority::from_governance(&row)?;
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
    pub(crate) fn settings_membership(&self, point: Option<MssqlPoolSettingsPoint>) -> MssqlPoolSettingsMembership {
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
    pub(crate) async fn recheck(&self, reader: &mut impl NativeRead) -> Result<Self> {
        let row = one(reader, &pool_settings_membership_query()).await?;
        let observed_at = self.confirm_row(&row)?;
        let mut after = self.clone();
        after.observed_at = observed_at;
        Ok(after)
    }
    pub(crate) fn observed_at(&self) -> &str {
        &self.observed_at
    }
    pub(crate) fn confirmed_by(&self, after: &Self, observed_until: &str) -> bool {
        self.target == after.target
            && self.database == after.database
            && self.database_identity == after.database_identity
            && self.membership == after.membership
            && self.elastic_pool_error == after.elastic_pool_error
            && ObservationBounds::new(observed_until, &after.observed_at).is_some()
    }
    fn confirm_row(&self, row: &Rec) -> Result<String> {
        let (membership, at) = decode_membership(row)?;
        if membership != self.membership
            || pool_settings_membership_error(row)? != self.elastic_pool_error
            || culprit_mssql_knowledge::database_identity::DatabaseAuthority::from_governance(row)? != self.database
            || ObservationBounds::new(&self.observed_at, &at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(at)
    }
}

pub(crate) struct Read {
    pub values: Vec<SettingObservation>,
    pub point: MssqlPoolSettingsPoint,
}

pub(crate) async fn read(reader: &mut impl NativeRead, owner: &Context, limit: usize) -> Result<Read> {
    if limit < MSSQL_POOL_SETTING_NAMES.len() {
        return Err(CollectionStop::RowLimit.error());
    }
    let rows = reader
        .query(SETTINGS_LAYOUT_SQL, vec![], MSSQL_POOL_SETTING_NAMES.len() + 1)
        .await
        .map_err(crate::read::ReadError::into_error)?;
    if !supports_pool_settings_layout(rows.iter().map(|row| &**row))? {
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

fn decode(row: &Rec, name: &str) -> Result<SettingObservation> {
    let value = decode_pool_setting_value(row, name)?;
    let value = SettingObservation {
        source: MSSQL_POOL_SETTINGS_SOURCE.into(),
        namespace: MSSQL_POOL_SETTINGS_NAMESPACE.into(),
        name: name.into(),
        scope: MeasurementScope::Pool,
        nature: SettingNature::Configuration,
        value,
        value_in_use: None,
        value_for_secondary: None,
        unit: mssql_pool_setting_unit(name).map(str::to_owned),
        native_context: None,
        native_source: Some(MSSQL_POOL_SETTINGS_NAMESPACE.into()),
        pending_restart: None,
        native_is_default: None,
        default_value: None,
        default_source: SettingDefaultSource::Unknown,
    };
    if !value.is_valid() {
        return Err(invalid_data());
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
