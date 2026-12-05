use super::*;
use crate::row::{
    NativeRow, boolean, database_writable, integer, invalid_data, optional_boolean, optional_integer,
    optional_signed_integer, optional_text, text,
};
use culprit_model::{DatabaseIdentity, time::canonical_time};

impl BackupRow {
    pub fn decode(
        row: &NativeRow,
        scope: &MssqlBackupHistoryScope,
        database: &DatabaseIdentity,
        writable: bool,
        verified_azure_identity: Option<AzureDatabaseAuthority>,
    ) -> Result<Self> {
        let database_id = u32::try_from(integer(row, "selected_database_id")?).map_err(|_| invalid_data())?;
        let database_name = text(row, "selected_database_name")?;
        if database.engine != ID
            || database_id != scope.database_id
            || database_name != database.database
            || database_writable(row)? != Some(writable)
        {
            return changed();
        }
        let (identity, record) = match scope.profile {
            MssqlBackupHistoryProfile::AzureSqlDatabase => {
                let identity = verified_azure_identity.ok_or_else(invalid_data)?;
                if !database.incarnation.as_ref().is_some_and(|id| identity.logical_guid.eq_ignore_ascii_case(id))
                    || !scope
                        .native_database
                        .qualifiers
                        .get("physical_database_guid")
                        .is_some_and(|id| identity.physical_guid.eq_ignore_ascii_case(id))
                {
                    return changed();
                }
                (BackupRowAuthority::Azure(identity), decode_azure(row)?)
            }
            MssqlBackupHistoryProfile::SqlServerMsdb | MssqlBackupHistoryProfile::ManagedInstanceMsdb => {
                let recovery_fork_guid = uuid(row, "selected_recovery_fork_guid")?;
                let database_guid = uuid(row, "selected_database_guid")?;
                let qualifiers = &scope.native_database.qualifiers;
                if verified_azure_identity.is_some()
                    || !qualifiers.get("database_guid").is_some_and(|id| database_guid.eq_ignore_ascii_case(id))
                    || !qualifiers
                        .get("recovery_fork_guid")
                        .is_some_and(|id| recovery_fork_guid.eq_ignore_ascii_case(id))
                {
                    return changed();
                }
                (BackupRowAuthority::Msdb { database_guid, recovery_fork_guid }, decode_msdb(row)?)
            }
        };
        Ok(Self {
            database: database_name,
            database_id,
            writable,
            observed_at: UtcInstant::try_from(canonical_time(&text(row, "observed_at")?)?)?,
            identity,
            record,
        })
    }
}

fn decode_azure(row: &NativeRow) -> Result<MssqlBackupRecord> {
    Ok(MssqlBackupRecord::AzureSqlDatabase(Box::new(MssqlAzureSqlBackup {
        backup_file_id: uuid(row, "backup_file_id")?,
        logical_database_id: uuid(row, "logical_database_id")?,
        physical_database_name: text(row, "physical_database_name")?,
        logical_server_name: text(row, "logical_server_name")?,
        logical_database_name: text(row, "logical_database_name")?,
        started_without_offset: normalize_clock(&text(row, "started_without_offset")?, "0001")?,
        finished_without_offset: normalize_clock(&text(row, "finished_without_offset")?, "0001")?,
        backup_type: backup_type(&text(row, "backup_type")?)?,
        in_retention: boolean(row, "in_retention")?,
    })))
}

fn decode_msdb(row: &NativeRow) -> Result<MssqlBackupRecord> {
    Ok(MssqlBackupRecord::Msdb(Box::new(MssqlMsdbBackup {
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
    })))
}

fn uuid(row: &NativeRow, name: &str) -> Result<String> {
    normalize_guid(text(row, name)?)
}

fn optional_uuid(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_text(row, name)?.map(normalize_guid).transpose()
}

fn normalize_guid(value: String) -> Result<String> {
    if !native_guid(&value) {
        return Err(invalid_data());
    }
    Ok(value.to_ascii_lowercase())
}

fn local_time(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_text(row, name)?.map(|value| normalize_clock(&value, "1753")).transpose()
}

fn normalize_clock(value: &str, minimum_year: &str) -> Result<String> {
    if !native_datetime(value, minimum_year, 7) {
        return Err(invalid_data());
    }
    let mut clock = value.to_owned();
    if clock.len() == 19 {
        clock.push('.');
    }
    clock.extend(std::iter::repeat_n('0', 27 - clock.len()));
    Ok(clock)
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
