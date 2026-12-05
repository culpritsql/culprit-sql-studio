//! Metadata-only, selected native database backup history. No media access, restore, backup or application work.
use crate::{
    deployment::NativeDeployment,
    read::{
        NativeRead, Parameter, ReadError, boolean, database_writable, integer, invalid_data, optional_boolean,
        optional_integer, optional_signed_integer, optional_text, text,
    },
    value::Rec,
};
use culprit_core::{Result, facts::mssql::read_contract, telemetry::*};
use culprit_model::UtcInstant;
use culprit_mssql_knowledge::{AzureDatabaseAuthority, SqlServerVersion, backup_history as contract};
mod authority;
pub(crate) use authority::Authority;
mod sql;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Metadata {
    pub scope: MssqlBackupHistoryScope,
    pub observed_at: String,
    pub layout_available: bool,
}
pub(crate) async fn metadata(reader: &mut impl NativeRead, authority: &Authority) -> Result<Metadata> {
    let rows = reader.query(&sql::metadata(authority.profile()), vec![], 2).await.map_err(ReadError::into_error)?;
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
                database: read_contract::local_database(&self.scope.native_database)?,
            },
        };
        contract::BackupWitness::bind(
            read_contract::context(&NativeReadContext {
                target: authority.database().into(),
                partition: authority.partition()?,
                observed_from: from.into(),
                observed_until: until.into(),
                database_writable: Some(authority.writable()?),
            })?,
            contract::BackupLayout {
                version,
                authority: observed,
                columns_match: self.layout_available,
                observed_at: UtcInstant::parse(&self.observed_at)?,
            },
        )
    }
}

pub(crate) struct Point {
    database: String,
    database_id: u32,
    writable: bool,
    identity: contract::BackupRowAuthority,
    pub observed_at: String,
    pub record: MssqlBackupRecord,
}
impl Point {
    pub fn declared(&self) -> Result<contract::BackupRow> {
        Ok(contract::BackupRow {
            database: self.database.clone(),
            database_id: self.database_id,
            writable: self.writable,
            observed_at: UtcInstant::parse(&self.observed_at)?,
            identity: self.identity.clone(),
            record: contract_record(&self.record),
        })
    }

    pub fn bind(
        self,
        context: &NativeReadContext,
        scope: &MssqlBackupHistoryScope,
        position: u32,
    ) -> Result<culprit_core::Observation> {
        let point = MssqlBackupHistoryObservation {
            context: context.clone(),
            scope: scope.clone(),
            observed_at: self.observed_at,
            position,
            record: self.record,
        };
        Ok(culprit_core::Observation::sample(
            MSSQL_BACKUP_HISTORY_SOURCE,
            point.key()?,
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlBackupHistory(Box::new(point)),
            )),
        ))
    }
}
pub(crate) async fn read(
    reader: &mut impl NativeRead,
    authority: &Authority,
    metadata: &Metadata,
    limit: u32,
) -> Result<Vec<Point>> {
    if limit == 0 || limit > MAX_MSSQL_BACKUP_HISTORY_ROWS {
        return Err(invalid_data());
    }
    metadata.witness(authority, authority.at(), &metadata.observed_at)?.require_layout()?;
    let mut parameters =
        vec![Parameter::Integer(i64::from(limit) + 1), Parameter::Text(uuid_value(authority.database_guid()?)?)];
    if authority.profile() != MssqlBackupHistoryProfile::AzureSqlDatabase {
        parameters.push(Parameter::Text(authority.database().database));
    }
    let rows = reader
        .query(&sql::history(authority.profile()), parameters, limit as usize + 1)
        .await
        .map_err(ReadError::into_error)?;
    let points = rows.iter().map(|row| decode(row, authority, metadata)).collect::<Result<Vec<_>>>()?;
    if !backup_history_roster_is_unique(points.iter().map(|point| &point.record)) {
        return Err(invalid_data());
    }
    Ok(points)
}
fn decode(row: &Rec, authority: &Authority, metadata: &Metadata) -> Result<Point> {
    let database_id = u32::try_from(integer(row, "selected_database_id")?).map_err(|_| invalid_data())?;
    let database = text(row, "selected_database_name")?;
    let writable = database_writable(row)?;
    if database_id != metadata.scope.database_id
        || database != authority.database().database
        || writable != Some(authority.writable()?)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let (identity, record) = match metadata.scope.profile {
        MssqlBackupHistoryProfile::AzureSqlDatabase => {
            let frame = crate::database_identity::Context::from_window(row)?;
            let original = authority.database();
            if frame.database != original.database
                || frame.writable != Some(authority.writable()?)
                || !frame
                    .incarnation
                    .as_ref()
                    .zip(original.incarnation.as_ref())
                    .is_some_and(|(current, original)| current.eq_ignore_ascii_case(original))
                || !frame.physical_incarnation().is_some_and(|id| {
                    metadata
                        .scope
                        .native_database
                        .qualifiers
                        .get("physical_database_guid")
                        .is_some_and(|original| id.eq_ignore_ascii_case(original))
                })
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            let identity = contract::BackupRowAuthority::Azure(AzureDatabaseAuthority {
                logical_guid: frame.incarnation.clone().ok_or_else(invalid_data)?,
                physical_guid: frame.physical_incarnation().ok_or_else(invalid_data)?.into(),
            });
            (
                identity,
                MssqlBackupRecord::AzureSqlDatabase(Box::new(MssqlAzureSqlBackup {
                    backup_file_id: uuid(row, "backup_file_id")?,
                    logical_database_id: uuid(row, "logical_database_id")?,
                    physical_database_name: text(row, "physical_database_name")?,
                    logical_server_name: text(row, "logical_server_name")?,
                    logical_database_name: text(row, "logical_database_name")?,
                    started_without_offset: crate::sql_time::native_time(&text(row, "started_without_offset")?)?,
                    finished_without_offset: crate::sql_time::native_time(&text(row, "finished_without_offset")?)?,
                    backup_type: backup_type(&text(row, "backup_type")?)?,
                    in_retention: boolean(row, "in_retention")?,
                })),
            )
        }
        MssqlBackupHistoryProfile::SqlServerMsdb | MssqlBackupHistoryProfile::ManagedInstanceMsdb => {
            let fork = uuid(row, "selected_recovery_fork_guid")?;
            let database_guid = uuid(row, "selected_database_guid")?;
            if !database_guid.eq_ignore_ascii_case(authority.database_guid()?)
                || !authority.recovery_fork().is_some_and(|original| fork.eq_ignore_ascii_case(original))
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            let identity = contract::BackupRowAuthority::Msdb { database_guid, recovery_fork_guid: fork };
            (
                identity,
                MssqlBackupRecord::Msdb(Box::new(MssqlMsdbBackup {
                    backup_set_id: integer(row, "backup_set_id")?.try_into().map_err(|_| invalid_data())?,
                    backup_set_uuid: uuid(row, "backup_set_uuid")?,
                    database_guid: uuid(row, "database_guid")?,
                    database_name: text(row, "database_name")?,
                    family_guid: optional_uuid(row, "family_guid")?,
                    first_recovery_fork_guid: optional_uuid(row, "first_recovery_fork_guid")?,
                    last_recovery_fork_guid: optional_uuid(row, "last_recovery_fork_guid")?,
                    started_without_offset: local_time(row, "started_without_offset")?,
                    finished_without_offset: local_time(row, "finished_without_offset")?,
                    time_zone_quarter_hours: optional_signed_integer(row, "time_zone")?
                        .map(i16::try_from)
                        .transpose()
                        .map_err(|_| invalid_data())?,
                    backup_type: optional_text(row, "backup_type")?.map(|value| backup_type(&value)).transpose()?,
                    size_bytes: optional_text(row, "size_bytes")?,
                    compressed_size_bytes: optional_text(row, "compressed_size_bytes")?,
                    initiator_user_name: optional_text(row, "user_name")?,
                    server_name: optional_text(row, "server_name")?,
                    machine_name: optional_text(row, "machine_name")?,
                    software: MssqlBackupSoftware {
                        vendor_id: optional_signed_integer(row, "software_vendor_id")?
                            .map(i32::try_from)
                            .transpose()
                            .map_err(|_| invalid_data())?,
                        major: optional_integer(row, "software_major_version")?
                            .map(u8::try_from)
                            .transpose()
                            .map_err(|_| invalid_data())?,
                        minor: optional_integer(row, "software_minor_version")?
                            .map(u8::try_from)
                            .transpose()
                            .map_err(|_| invalid_data())?,
                        build: optional_signed_integer(row, "software_build_version")?
                            .map(i16::try_from)
                            .transpose()
                            .map_err(|_| invalid_data())?,
                    },
                    lsns: MssqlBackupLsns {
                        first: optional_text(row, "first_lsn")?,
                        last: optional_text(row, "last_lsn")?,
                        checkpoint: optional_text(row, "checkpoint_lsn")?,
                        database_backup: optional_text(row, "database_backup_lsn")?,
                        differential_base: optional_text(row, "differential_base_lsn")?,
                        fork_point: optional_text(row, "fork_point_lsn")?,
                    },
                    flags: MssqlBackupFlags {
                        copy_only: optional_boolean(row, "is_copy_only")?,
                        snapshot: optional_boolean(row, "is_snapshot")?,
                        checksums: optional_boolean(row, "has_backup_checksums")?,
                        damaged: optional_boolean(row, "is_damaged")?,
                        begins_log_chain: optional_boolean(row, "begins_log_chain")?,
                        incomplete_metadata: optional_boolean(row, "has_incomplete_metadata")?,
                    },
                })),
            )
        }
    };
    Ok(Point {
        database,
        database_id,
        writable: writable.ok_or_else(invalid_data)?,
        identity,
        observed_at: canonical_time(&text(row, "observed_at")?)?,
        record,
    })
}
fn contract_type(value: MssqlBackupType) -> contract::MssqlBackupType {
    match value {
        MssqlBackupType::Database => contract::MssqlBackupType::Database,
        MssqlBackupType::DifferentialDatabase => contract::MssqlBackupType::DifferentialDatabase,
        MssqlBackupType::Log => contract::MssqlBackupType::Log,
        MssqlBackupType::File => contract::MssqlBackupType::File,
        MssqlBackupType::DifferentialFile => contract::MssqlBackupType::DifferentialFile,
        MssqlBackupType::Partial => contract::MssqlBackupType::Partial,
        MssqlBackupType::DifferentialPartial => contract::MssqlBackupType::DifferentialPartial,
    }
}

fn contract_record(record: &MssqlBackupRecord) -> contract::MssqlBackupRecord {
    match record {
        MssqlBackupRecord::AzureSqlDatabase(row) => {
            contract::MssqlBackupRecord::AzureSqlDatabase(Box::new(contract::MssqlAzureSqlBackup {
                backup_file_id: row.backup_file_id.clone(),
                logical_database_id: row.logical_database_id.clone(),
                physical_database_name: row.physical_database_name.clone(),
                logical_server_name: row.logical_server_name.clone(),
                logical_database_name: row.logical_database_name.clone(),
                started_without_offset: row.started_without_offset.clone(),
                finished_without_offset: row.finished_without_offset.clone(),
                backup_type: contract_type(row.backup_type),
                in_retention: row.in_retention,
            }))
        }
        MssqlBackupRecord::Msdb(row) => contract::MssqlBackupRecord::Msdb(Box::new(contract::MssqlMsdbBackup {
            backup_set_id: row.backup_set_id,
            backup_set_uuid: row.backup_set_uuid.clone(),
            database_guid: row.database_guid.clone(),
            database_name: row.database_name.clone(),
            family_guid: row.family_guid.clone(),
            first_recovery_fork_guid: row.first_recovery_fork_guid.clone(),
            last_recovery_fork_guid: row.last_recovery_fork_guid.clone(),
            started_without_offset: row.started_without_offset.clone(),
            finished_without_offset: row.finished_without_offset.clone(),
            time_zone_quarter_hours: row.time_zone_quarter_hours,
            backup_type: row.backup_type.map(contract_type),
            size_bytes: row.size_bytes.clone(),
            compressed_size_bytes: row.compressed_size_bytes.clone(),
            initiator_user_name: row.initiator_user_name.clone(),
            server_name: row.server_name.clone(),
            machine_name: row.machine_name.clone(),
            software: contract::MssqlBackupSoftware {
                vendor_id: row.software.vendor_id,
                major: row.software.major,
                minor: row.software.minor,
                build: row.software.build,
            },
            lsns: contract::MssqlBackupLsns {
                first: row.lsns.first.clone(),
                last: row.lsns.last.clone(),
                checkpoint: row.lsns.checkpoint.clone(),
                database_backup: row.lsns.database_backup.clone(),
                differential_base: row.lsns.differential_base.clone(),
                fork_point: row.lsns.fork_point.clone(),
            },
            flags: contract::MssqlBackupFlags {
                copy_only: row.flags.copy_only,
                snapshot: row.flags.snapshot,
                checksums: row.flags.checksums,
                damaged: row.flags.damaged,
                begins_log_chain: row.flags.begins_log_chain,
                incomplete_metadata: row.flags.incomplete_metadata,
            },
        })),
    }
}

fn uuid_value(value: &str) -> Result<String> {
    let id = tiberius::Uuid::parse_str(value).map_err(|_| invalid_data())?;
    if id.is_nil() {
        return Err(invalid_data());
    }
    Ok(id.to_string())
}
fn uuid(row: &Rec, name: &str) -> Result<String> {
    uuid_value(&text(row, name)?)
}
fn optional_uuid(row: &Rec, name: &str) -> Result<Option<String>> {
    optional_text(row, name)?.map(|value| uuid_value(&value)).transpose()
}
fn local_time(row: &Rec, name: &str) -> Result<Option<String>> {
    optional_text(row, name)?.map(|value| crate::sql_time::native_time(&value)).transpose()
}
fn backup_type(value: &str) -> Result<MssqlBackupType> {
    Ok(match value {
        "D" => MssqlBackupType::Database,
        "I" => MssqlBackupType::DifferentialDatabase,
        "L" => MssqlBackupType::Log,
        "F" => MssqlBackupType::File,
        "G" => MssqlBackupType::DifferentialFile,
        "P" => MssqlBackupType::Partial,
        "Q" => MssqlBackupType::DifferentialPartial,
        _ => return Err(invalid_data()),
    })
}
#[cfg(test)]
pub(crate) mod tests;
