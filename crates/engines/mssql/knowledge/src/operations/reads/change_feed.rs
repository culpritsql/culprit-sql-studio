//! Database-local change-feed progress and errors. No feature configuration or private error text is read.
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::{MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead};
use crate::local_source::Context;
use crate::local_source::Detail;
use crate::operations::change_feed::*;
use crate::operations::reads::change_capture::{Changes, bounded_budget, changes, local_time, native_id, native_lsn};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, Recipe, Repeats,
    WithoutRights,
};
use crate::rights;
use crate::row::NativeRow;
use crate::row::{
    RowError, invalid_data, optional_boolean, optional_count, optional_number_id, optional_signed_integer,
    optional_text, text,
};
use crate::safety::{Admission, DeclaredSql, snapshot::admitted};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::Result;
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_model::time::canonical_time;
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::{CollectionStop, NativeReadContext};
use culprit_protocol::{DatasetFields, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
pub mod sql;

/// How the change feed of a database goes on, with its newest errors.
pub struct ChangeFeed;

impl DeclaredRecipe for ChangeFeed {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.change-feed"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(admitted(vec![sql::availability(), sql::SCANS.to_owned(), sql::ERRORS.to_owned()])),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![
            (&["AS scan_layout"], vec![fixture::availability_row()]),
            (&[sql::SCANS], vec![fixture::scan_row()]),
            (&[sql::ERRORS], vec![fixture::error_row()]),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "empty_scans": "2", "latency_seconds": "3", "transactions": "9007199254740993" })
    }
}

impl OwnRead for ChangeFeed {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::ChangeFeed));
    const SOURCES: &'static [&'static str] =
        &[MSSQL_CHANGE_FEED_STATUS_SOURCE, MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_ERRORS_SOURCE];
    const READER: Reader = Reader::ChangeCapture;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for ChangeFeed {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::ChangeFeed)),
        answered_by: None,
        read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
    };
}

pub type Point = crate::operations::reads::change_capture::TimedChange<MssqlChangeFeedData>;
impl Point {
    pub fn bind(self, context: &NativeReadContext, position: u32) -> MssqlChangeFeedObservation {
        MssqlChangeFeedObservation {
            context: context.clone(),
            database_id: self.database_id,
            observed_at: self.observed_at,
            position,
            reset: culprit_model::ResetMarker::Unknown,
            data: self.data,
        }
    }
}
pub async fn availability(reader: &mut impl SqlServerSession, context: &Context) -> Result<Point> {
    let rows = reader.query(&sql::availability(), vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Ok(point(
        row,
        context.database_id,
        MssqlChangeFeedData::Availability(MssqlChangeFeedAvailability {
            native_major: context.activity.major,
            native_edition: context.activity.edition,
            has_database_state: optional_boolean(row, "has_database_state")?,
            has_database_performance_state: optional_boolean(row, "has_database_performance_state")?,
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
            MssqlChangeFeedData::ScanSession(Box::new(MssqlChangeFeedScanSession {
                session_id: native_id(row, "session_id")?,
                started_without_offset: local_time(row, "started")?,
                ended_without_offset: local_time(row, "ended")?,
                native_phase: optional_text(row, "batch_processing_phase")?,
                duration_seconds: optional_count(row, "duration")?,
                error_count: optional_count(row, "error_count")?,
                transactions: optional_count(row, "tran_count")?,
                log_records: optional_count(row, "log_record_count")?,
                commands: optional_count(row, "command_count")?,
                schema_changes: optional_count(row, "schema_change_count")?,
                empty_scans: optional_count(row, "empty_scan_count")?,
                failed_sessions: optional_count(row, "failed_sessions_count")?,
                latency_seconds: optional_count(row, "latency")?,
                processed_commit_without_offset: local_time(row, "processed_commit")?,
                batch_start_lsn: native_lsn(row, "batch_start_lsn")?,
                currently_processed_lsn: native_lsn(row, "currently_processed_lsn")?,
                batch_end_lsn: native_lsn(row, "batch_end_lsn")?,
                processed_commit_lsn: native_lsn(row, "currently_processed_commit_lsn")?,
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
            MssqlChangeFeedData::Error(Box::new(MssqlChangeFeedError {
                session_id: native_id(row, "session_id")?,
                source_task: optional_number_id(row, "source_task")?,
                table_id: optional_signed_integer(row, "table_id")?,
                table_group_id: optional_text(row, "table_group_id")?,
                capture_phase_number: optional_number_id(row, "capture_phase_number")?,
                entered_without_offset: local_time(row, "entered")?,
                error_number: native_id(row, "error_number")?,
                severity: crate::row::code(row, "error_severity")?,
                state: crate::row::code(row, "error_state")?,
                command_id: optional_number_id(row, "command_id")?,
                batch_start_lsn: native_lsn(row, "batch_start_lsn")?,
                batch_end_lsn: native_lsn(row, "batch_end_lsn")?,
                transaction_begin_lsn: native_lsn(row, "tran_begin_lsn")?,
                transaction_commit_lsn: native_lsn(row, "tran_commit_lsn")?,
                sequence_value: native_lsn(row, "sequence_value")?,
            })),
        )
    })
    .await
}
fn point(row: &NativeRow, database_id: u32, data: MssqlChangeFeedData) -> Result<Point, RowError> {
    if !data.is_valid() {
        return Err(invalid_data().into());
    }
    if native_id(row, "database_id")? != database_id {
        return Err(CollectionStop::SourceChanged.error().into());
    }
    Ok(Point { database_id, observed_at: canonical_time(&text(row, "observed_at")?)?, data })
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
