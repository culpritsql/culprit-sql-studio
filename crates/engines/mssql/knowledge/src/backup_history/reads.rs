//! Metadata-only, selected native database backup history. No media access, restore, backup or application work.
use crate::backup_history::sql::{MOST_LOOKED_AT, MOST_OF_EACH_KIND};
use crate::backup_history::{MAX_ROWS, MssqlBackupHistoryProfile, MssqlBackupHistoryScope, MssqlBackupRecord};
use crate::platform::NativeDeployment;
use crate::row::{NativeRow, boolean, database_writable, integer, invalid_data, text};
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use crate::{AzureDatabaseAuthority, SqlServerVersion, backup_history as contract};
use culprit_model::coverage::SourcePart;
use culprit_model::time::canonical_time;
use culprit_model::{Result, UtcInstant};
use culprit_protocol::{CollectionStop, NativeReadContext};
mod authority;
mod capture;
pub use authority::Authority;
pub use capture::{BackupHistory, Capture, bounded_budget};

#[derive(Clone, PartialEq, Eq)]
pub struct Metadata {
    pub scope: MssqlBackupHistoryScope,
    pub observed_at: String,
    pub layout_available: bool,
}
pub async fn metadata(reader: &mut impl SqlServerSession, authority: &Authority) -> Result<Metadata> {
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
        scope: authority.scope(crate::row::code(row, "database_id")?, hyperscale)?,
        observed_at: canonical_time(&text(row, "observed_at")?)?,
        layout_available: boolean(row, "layout_available")?,
    })
}
impl Metadata {
    pub fn witness(&self, authority: &Authority, from: &str, until: &str) -> Result<contract::BackupWitness> {
        let version = SqlServerVersion::from_native(authority.edition(), authority.major())?;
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
                database: crate::LocalDatabaseAuthority::from_identity(&self.scope.native_database)?,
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

/// The backups that a read has room for.
pub struct Listed {
    pub backups: Vec<contract::BackupRow>,
    /// Those that came and have no room. They say as much about the source as the others.
    pub left_out: Vec<contract::BackupRow>,
    /// What they are, if the history has more of them.
    pub part: Option<SourcePart>,
}

/// The newest backups. If there are more of them than the caller has room for, the newest one of each kind is among them: a
/// log backup every five minutes would otherwise push the last full one out of the list after a few hours.
pub async fn read(
    reader: &mut impl SqlServerSession,
    authority: &Authority,
    metadata: &Metadata,
    limit: u32,
) -> Result<Listed> {
    if limit == 0 || limit > MAX_ROWS {
        return Err(invalid_data());
    }
    metadata.witness(authority, authority.at(), &metadata.observed_at)?.require_layout()?;
    let mut parameters =
        vec![SqlParameter::Integer(i64::from(limit) + 1), SqlParameter::Text(uuid_value(authority.database_guid()?)?)];
    if authority.profile() != MssqlBackupHistoryProfile::AzureSqlDatabase {
        parameters.push(SqlParameter::Text(authority.database().database));
    }
    let rows = reader
        .query(&contract::history_sql(authority.profile()), parameters, limit as usize + 1)
        .await
        .map_err(ReadError::into_error)?;
    let mut points = rows.iter().map(|row| decode(row, authority, metadata)).collect::<Result<Vec<_>>>()?;
    if !contract::backup_history_roster_is_unique(points.iter().map(|point| &point.record)) {
        return Err(invalid_data());
    }
    let limit = limit as usize;
    if points.len() <= limit {
        return Ok(Listed { backups: points, left_out: vec![], part: None });
    }
    let mut left_out = points.split_off(limit);
    let first_rows = SourcePart::FirstRows { of: None };
    let Some(room) = limit.checked_sub(MOST_OF_EACH_KIND).filter(|room| *room > 0) else {
        return Ok(Listed { backups: points, left_out, part: Some(first_rows) });
    };
    match newest_of_each_kind(reader, authority, metadata, &points[room - 1]).await {
        Ok((newest, saw_all)) => {
            left_out.extend(points.drain(room..));
            points.extend(newest);
            let mut kept = contract::BackupKeys::default();
            points.retain(|point| kept.insert(&point.record));
            let part = if saw_all { SourcePart::NewestOfEachKind } else { first_rows };
            Ok(Listed { backups: points, left_out, part: Some(part) })
        }
        Err(error) if stops_remaining_reads(&error) => Err(error),
        // The newest ones are still true.
        Err(_) => Ok(Listed { backups: points, left_out, part: Some(first_rows) }),
    }
}

/// The newest usable backup of each kind that is older than `oldest`, and whether the whole history was looked at.
async fn newest_of_each_kind(
    reader: &mut impl SqlServerSession,
    authority: &Authority,
    metadata: &Metadata,
    oldest: &contract::BackupRow,
) -> Result<(Vec<contract::BackupRow>, bool)> {
    let guid = SqlParameter::Text(uuid_value(authority.database_guid()?)?);
    let (parameters, key) = match &oldest.record {
        MssqlBackupRecord::AzureSqlDatabase(_) => (vec![guid], "backup_file_id"),
        MssqlBackupRecord::Msdb(oldest) => {
            let name = SqlParameter::Text(authority.database().database);
            let (most, below) =
                (SqlParameter::Integer(MOST_LOOKED_AT), SqlParameter::Integer(oldest.backup_set_id.into()));
            (vec![most, guid, name, below], "backup_set_id")
        }
    };
    let sql = contract::newest_of_each_kind_sql(authority.profile());
    let rows = reader.query(&sql, parameters, MOST_OF_EACH_KIND).await.map_err(ReadError::into_error)?;
    let saw_all = boolean(rows.first().ok_or_else(invalid_data)?, "saw_all")?;
    // A kind without a backup has a row with nothing in it.
    let found = rows.iter().filter(|row| row.str(key).is_some());
    Ok((found.map(|row| decode(row, authority, metadata)).collect::<Result<_>>()?, saw_all))
}
fn decode(row: &NativeRow, authority: &Authority, metadata: &Metadata) -> Result<contract::BackupRow> {
    let database = authority.database();
    let writable = authority.writable()?;
    let azure_identity = if metadata.scope.profile == MssqlBackupHistoryProfile::AzureSqlDatabase {
        let frame = crate::database_identity::DatabaseAuthority::from_window(row)?;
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
    let id = uuid::Uuid::parse_str(value).map_err(|_| invalid_data())?;
    if id.is_nil() {
        return Err(invalid_data());
    }
    Ok(id.to_string())
}
