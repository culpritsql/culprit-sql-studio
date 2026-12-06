//! Metadata-only, selected native database backup history. No media access, restore, backup or application work.
use crate::{
    read::{NativeRead, Parameter, ReadError, boolean, database_writable, integer, invalid_data, text},
    value::Rec,
};
use culprit_model::{Result, UtcInstant, time::canonical_time};
use culprit_mssql_knowledge::backup_history::{MAX_ROWS, MssqlBackupHistoryProfile, MssqlBackupHistoryScope};
use culprit_mssql_knowledge::platform::NativeDeployment;
use culprit_mssql_knowledge::{AzureDatabaseAuthority, SqlServerVersion, backup_history as contract};
use culprit_protocol::{CollectionStop, NativeReadContext};
mod authority;
pub(crate) mod capture;
pub(crate) use authority::Authority;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Metadata {
    pub scope: MssqlBackupHistoryScope,
    pub observed_at: String,
    pub layout_available: bool,
}
pub(crate) async fn metadata(reader: &mut impl NativeRead, authority: &Authority) -> Result<Metadata> {
    let rows =
        reader.query(&contract::metadata_sql(authority.profile()), vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else {
        return Err(invalid_data());
    };
    if integer(row, "engine_edition")? != authority.edition()
        || text(row, "major")?.parse::<u32>().map_err(|_| invalid_data())? != authority.major()
        || text(row, "database_name")? != authority.database().database
        || database_writable(row)? != Some(authority.writable()?)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let deployment = NativeDeployment::decode(row)?;
    let hyperscale = if authority.profile() == MssqlBackupHistoryProfile::AzureSqlDatabase {
        if deployment.hyperscale() {
            Some(true)
        } else if deployment.conventional() {
            Some(false)
        } else {
            None
        }
    } else {
        None
    };
    Ok(Metadata {
        scope: authority.scope(integer(row, "database_id")?.try_into().map_err(|_| invalid_data())?, hyperscale)?,
        observed_at: canonical_time(&text(row, "observed_at")?)?,
        layout_available: boolean(row, "layout_available")?,
    })
}
impl Metadata {
    pub fn witness(&self, authority: &Authority, from: &str, until: &str) -> Result<contract::BackupWitness> {
        let version = SqlServerVersion {
            edition: authority.edition().try_into().map_err(|_| invalid_data())?,
            major: authority.major(),
        };
        let observed = match self.scope.profile {
            MssqlBackupHistoryProfile::AzureSqlDatabase => contract::BackupAuthority::Azure {
                database: AzureDatabaseAuthority {
                    logical_guid: self.scope.native_database.id.clone(),
                    physical_guid: self
                        .scope
                        .native_database
                        .qualifiers
                        .get("physical_database_guid")
                        .ok_or_else(invalid_data)?
                        .clone(),
                },
                database_id: self.scope.database_id,
                hyperscale: self.scope.hyperscale,
            },
            _ => contract::BackupAuthority::Msdb {
                database: culprit_mssql_knowledge::LocalDatabaseAuthority::from_identity(&self.scope.native_database)?,
            },
        };
        contract::BackupWitness::bind(
            NativeReadContext {
                target: authority.database().into(),
                partition: authority.partition()?,
                observed_from: from.into(),
                observed_until: until.into(),
                database_writable: Some(authority.writable()?),
            },
            contract::BackupLayout {
                version,
                authority: observed,
                columns_match: self.layout_available,
                observed_at: UtcInstant::parse(&self.observed_at)?,
            },
        )
    }
}

pub(crate) async fn read(
    reader: &mut impl NativeRead,
    authority: &Authority,
    metadata: &Metadata,
    limit: u32,
) -> Result<Vec<contract::BackupRow>> {
    if limit == 0 || limit > MAX_ROWS {
        return Err(invalid_data());
    }
    metadata.witness(authority, authority.at(), &metadata.observed_at)?.require_layout()?;
    let mut parameters =
        vec![Parameter::Integer(i64::from(limit) + 1), Parameter::Text(uuid_value(authority.database_guid()?)?)];
    if authority.profile() != MssqlBackupHistoryProfile::AzureSqlDatabase {
        parameters.push(Parameter::Text(authority.database().database));
    }
    let rows = reader
        .query(&contract::history_sql(authority.profile()), parameters, limit as usize + 1)
        .await
        .map_err(ReadError::into_error)?;
    let points = rows.iter().map(|row| decode(row, authority, metadata)).collect::<Result<Vec<_>>>()?;
    if !contract::backup_history_roster_is_unique(points.iter().map(|point| &point.record)) {
        return Err(invalid_data());
    }
    Ok(points)
}
fn decode(row: &Rec, authority: &Authority, metadata: &Metadata) -> Result<contract::BackupRow> {
    let database = authority.database();
    let writable = authority.writable()?;
    let azure_identity = if metadata.scope.profile == MssqlBackupHistoryProfile::AzureSqlDatabase {
        let frame = culprit_mssql_knowledge::database_identity::DatabaseAuthority::from_window(row)?;
        if frame.database != database.database || frame.writable != Some(writable) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let physical_guid = frame.physical_incarnation().ok_or_else(invalid_data)?.to_owned();
        Some(AzureDatabaseAuthority { logical_guid: frame.incarnation.ok_or_else(invalid_data)?, physical_guid })
    } else {
        None
    };
    contract::BackupRow::decode(row, &metadata.scope, &database, writable, azure_identity)
}
fn uuid_value(value: &str) -> Result<String> {
    let id = tiberius::Uuid::parse_str(value).map_err(|_| invalid_data())?;
    if id.is_nil() {
        return Err(invalid_data());
    }
    Ok(id.to_string())
}
#[cfg(test)]
pub(crate) mod tests;
