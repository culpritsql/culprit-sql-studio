//! Read-only database-local CDC statistics. Native errors are retained without their private message text.
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::{MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead};
use crate::local_source::Context;
use crate::local_source::Detail;
use crate::operations::cdc::*;
use crate::operations::reads::change_capture::{Changes, bounded_budget, changes, local_time, native_id, native_lsn};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, Recipe, Repeats,
    WithoutRights,
};
use crate::rights;
use crate::row::NativeRow;
use crate::row::{RowError, invalid_data, optional_boolean, optional_count, optional_number_id, optional_text, text};
use crate::safety::{Admission, DeclaredSql, snapshot::admitted};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_model::time::canonical_time;
use culprit_model::{Result, catalog_key};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::{CollectionStop, NativeReadContext};
use culprit_protocol::{DatasetFields, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
pub mod sql;

/// How the change data capture of a database goes on, with its newest errors.
pub struct ChangeDataCapture;

impl DeclaredRecipe for ChangeDataCapture {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.cdc"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::WithoutAPart(catalog_key!("view.cdc.limit.read_only")),
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(admitted(vec![sql::status(), sql::SCANS.to_owned(), sql::ERRORS.to_owned()])),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![
            (&["AS scan_layout"], vec![fixture::status_row()]),
            (&[sql::SCANS], vec![fixture::scan_row()]),
            (&[sql::ERRORS], vec![fixture::error_row()]),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "phase_number": 2,
            "session_id": 7,
            "start_lsn": "00000016:00000058:0001",
            "error_number": 2628,
        })
    }
}

impl OwnRead for ChangeDataCapture {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::Cdc));
    const SOURCES: &'static [&'static str] =
        &[MSSQL_CDC_STATUS_SOURCE, MSSQL_CDC_SCANS_SOURCE, MSSQL_CDC_ERRORS_SOURCE];
    const READER: Reader = Reader::ChangeCapture;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for ChangeDataCapture {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::Cdc)),
        answered_by: None,
        read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
    };
}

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
    Ok(point(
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
    )?)
}
pub async fn scans(reader: &mut impl SqlServerSession, database_id: u32, limit: usize) -> Result<Changes<Point>> {
    changes(reader, sql::SCANS, limit, |row| {
        point(
            row,
            database_id,
            MssqlCdcData::ScanSession(Box::new(MssqlCdcScanSession {
                session_id: native_id(row, "session_id")?,
                started_without_offset: local_time(row, "started")?,
                ended_without_offset: local_time(row, "ended")?,
                native_phase: optional_text(row, "scan_phase")?,
                duration_seconds: optional_count(row, "duration")?,
                error_count: optional_count(row, "error_count")?,
                transactions: optional_count(row, "tran_count")?,
                log_records: optional_count(row, "log_record_count")?,
                commands: optional_count(row, "command_count")?,
                failed_sessions: optional_count(row, "failed_sessions_count")?,
                latency_seconds: optional_count(row, "latency")?,
                last_commit_without_offset: local_time(row, "last_commit")?,
                last_cdc_commit_without_offset: local_time(row, "last_cdc_commit")?,
                start_lsn: native_lsn(row, "start_lsn")?,
                current_lsn: native_lsn(row, "current_lsn")?,
                end_lsn: native_lsn(row, "end_lsn")?,
            })),
        )
    })
    .await
}
pub async fn errors(reader: &mut impl SqlServerSession, database_id: u32, limit: usize) -> Result<Changes<Point>> {
    changes(reader, sql::ERRORS, limit, |row| {
        point(
            row,
            database_id,
            MssqlCdcData::Error(MssqlCdcError {
                session_id: native_id(row, "session_id")?,
                phase_number: optional_number_id(row, "phase_number")?,
                entered_without_offset: local_time(row, "entered")?,
                error_number: native_id(row, "error_number")?,
                severity: crate::row::code(row, "error_severity")?,
                state: crate::row::code(row, "error_state")?,
                start_lsn: native_lsn(row, "start_lsn")?,
                begin_lsn: native_lsn(row, "begin_lsn")?,
                sequence_value: native_lsn(row, "sequence_value")?,
            }),
        )
    })
    .await
}
fn point(row: &NativeRow, database_id: u32, data: MssqlCdcData) -> Result<Point, RowError> {
    let native_database_id = native_id(row, "database_id")?;
    if !data.is_valid() {
        return Err(invalid_data().into());
    }
    if native_database_id != database_id {
        return Err(CollectionStop::SourceChanged.error().into());
    }
    Ok(Point { database_id, observed_at: canonical_time(&text(row, "observed_at")?)?, data })
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
