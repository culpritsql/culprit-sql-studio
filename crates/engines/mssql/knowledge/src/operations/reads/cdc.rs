//! Read-only database-local CDC statistics. Native errors are retained without their private message text.
use crate::local_source::Context;
use crate::operations::cdc::*;
use crate::operations::reads::change_capture::{local_time, native_id, native_lsn};
use crate::row::NativeRow;
use crate::row::{integer, invalid_data, optional_boolean, optional_counter, optional_integer, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_model::time::canonical_time;
use culprit_protocol::{CollectionStop, NativeReadContext};
pub mod sql;

pub type Point = crate::operations::reads::change_capture::TimedChange<MssqlCdcData>;
impl Point {
    pub fn bind(self, context: &NativeReadContext, position: u32) -> MssqlCdcObservation {
        MssqlCdcObservation {
            context: context.clone(),
            database_id: self.database_id,
            observed_at: self.observed_at,
            position,
            reset: culprit_model::ResetMarker::Unknown,
            data: self.data,
        }
    }
}

pub async fn status(reader: &mut impl SqlServerSession, context: &Context) -> Result<Point> {
    let permission = MssqlCdcPermission::for_major(context.activity.major);
    let rows = reader
        .query(&sql::status(), vec![SqlParameter::Text(permission.native_name().into())], 2)
        .await
        .map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    point(
        row,
        context.database_id,
        MssqlCdcData::Status(MssqlCdcStatus {
            native_major: context.activity.major,
            native_edition: context.activity.edition,
            enabled: optional_boolean(row, "enabled")?,
            permission,
            has_permission: optional_boolean(row, "has_permission")?,
            scan_layout_available: crate::row::boolean(row, "scan_layout")?,
            error_layout_available: crate::row::boolean(row, "error_layout")?,
        }),
    )
}
pub async fn scans(reader: &mut impl SqlServerSession, database_id: u32, limit: usize) -> Result<Vec<Point>> {
    let rows = reader
        .query(sql::SCANS, vec![SqlParameter::Integer(limit as i64 + 1)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    rows.iter()
        .map(|row| {
            point(
                row,
                database_id,
                MssqlCdcData::ScanSession(Box::new(MssqlCdcScanSession {
                    session_id: native_id(row, "session_id")?,
                    started_without_offset: local_time(row, "started")?,
                    ended_without_offset: local_time(row, "ended")?,
                    native_phase: optional_text(row, "scan_phase")?,
                    duration_seconds: optional_counter(row, "duration")?,
                    error_count: optional_counter(row, "error_count")?,
                    transactions: optional_counter(row, "tran_count")?,
                    log_records: optional_counter(row, "log_record_count")?,
                    commands: optional_counter(row, "command_count")?,
                    failed_sessions: optional_counter(row, "failed_sessions_count")?,
                    latency_seconds: optional_counter(row, "latency")?,
                    last_commit_without_offset: local_time(row, "last_commit")?,
                    last_cdc_commit_without_offset: local_time(row, "last_cdc_commit")?,
                    start_lsn: native_lsn(row, "start_lsn")?,
                    current_lsn: native_lsn(row, "current_lsn")?,
                    end_lsn: native_lsn(row, "end_lsn")?,
                })),
            )
        })
        .collect()
}
pub async fn errors(reader: &mut impl SqlServerSession, database_id: u32, limit: usize) -> Result<Vec<Point>> {
    let rows = reader
        .query(sql::ERRORS, vec![SqlParameter::Integer(limit as i64 + 1)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    rows.iter()
        .map(|row| {
            point(
                row,
                database_id,
                MssqlCdcData::Error(MssqlCdcError {
                    session_id: native_id(row, "session_id")?,
                    phase_number: optional_integer(row, "phase_number")?
                        .map(|value| value.try_into().map_err(|_| invalid_data()))
                        .transpose()?,
                    entered_without_offset: local_time(row, "entered")?,
                    error_number: native_id(row, "error_number")?,
                    severity: integer(row, "error_severity")?.try_into().map_err(|_| invalid_data())?,
                    state: integer(row, "error_state")?.try_into().map_err(|_| invalid_data())?,
                    start_lsn: native_lsn(row, "start_lsn")?,
                    begin_lsn: native_lsn(row, "begin_lsn")?,
                    sequence_value: native_lsn(row, "sequence_value")?,
                }),
            )
        })
        .collect()
}
fn point(row: &NativeRow, database_id: u32, data: MssqlCdcData) -> Result<Point> {
    let native_database_id = native_id(row, "database_id")?;
    if !data.is_valid() {
        return Err(invalid_data());
    }
    if native_database_id != database_id {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(Point { database_id, observed_at: canonical_time(&text(row, "observed_at")?)?, data })
}
