//! One held native Activity reader. A selected census population shares enrichment and presentation facts.
pub mod live;
pub mod telemetry;
pub use crate::activity::profile::ActivityBinding as ActivityApproval;

pub mod blocking;
pub mod capture;
pub mod census;
pub mod compiler_admission;
pub mod current_execution_profile;
pub mod current_request_work;
pub mod database_context;

pub mod memory;
pub mod page_targets;
pub mod participants;
pub mod readable_secondary_recovery;
pub mod resources;
pub mod rows;
pub mod worker_starvation;
pub use session_context::{ESTABLISHED_SESSION_SQL, established_login};
#[cfg(any(test, feature = "native-test-support"))]
pub mod current_request_work_fixture;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(any(test, feature = "native-test-support"))]
pub mod readable_secondary_recovery_fixture;
pub mod statement_identity;
pub mod tempdb;

use crate::row::NativeRow;
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;

use crate::activity::MssqlActivityPoint;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{ActivityKey, Error, ErrorCode, Result, StateSourceCoverage};
use culprit_protocol::activity::{ActivityDetailStatus, ActivityWaitOwner, CodeContent, RequestCode};
use culprit_protocol::activity::{ActivityFrameParticipant, ActivityIndex as NativeActivityIndex};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use std::collections::{BTreeMap, BTreeSet};

const DETAIL_METADATA_ALLOWANCE: u32 = 4096;
pub use crate::activity::reads::{ActivityContext, IdentityDetail, page_server_reads, sql};
pub use crate::activity::reads::{CURRENT_DATABASE_SCOPE, census_scope, session_context, visibility};
pub struct ReadOptions {
    pub budget: CollectionBudget,
    pub identity: IdentityDetail,
}
/// Intentionally not serializable: raw SQL is projected to Live or redacted by the export boundary.
#[derive(Clone)]
pub enum NativeStatement {
    Available(String),
    Unavailable(PayloadUnavailable),
}
impl NativeStatement {
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Available(text) => Some(text),
            Self::Unavailable(_) => None,
        }
    }
}
#[derive(Clone)]
pub struct RequestLocator {
    handle: String,
    start: i32,
    end: i32,
    database: i32,
}
#[derive(Clone)]
struct PreviousBatchLocator {
    start: String,
    end: String,
}
#[derive(Clone)]
pub struct ActivityRecord {
    pub facts: MssqlActivityPoint,
    pub current_sql: NativeStatement,
    pub previous_sql: NativeStatement,
    current_locator: Option<RequestLocator>,
    previous_locator: Option<PreviousBatchLocator>,
    grammar: &'static culprit_model::dialect::GrammarProfile,
}
impl ActivityRecord {
    pub fn current_locator(&self) -> Option<&RequestLocator> {
        self.current_locator.as_ref()
    }

    pub fn can_identify_session(&self) -> bool {
        self.facts.has_session_generation_authority()
    }
    pub fn into_redacted_point(self) -> MssqlActivityPoint {
        let mut observation = self.facts;
        if let Some(code) = observation.code.take() {
            // The text is the whole batch. It belongs to the code, and there is no statement.
            observation.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
            let content = match (code.content, self.current_sql) {
                (module @ CodeContent::Module { .. }, _) => module,
                (_, NativeStatement::Available(text)) => {
                    CodeContent::Batch { text: DefinitionPayload::sql_with_grammar(&text, self.grammar) }
                }
                (CodeContent::Batch { .. }, NativeStatement::Unavailable(reason)) => {
                    CodeContent::Batch { text: DefinitionPayload::Unavailable { reason } }
                }
                (CodeContent::Unknown, NativeStatement::Unavailable(_)) => CodeContent::Unknown,
            };
            observation.code = Some(RequestCode { identity: code.identity, content });
            return observation;
        }
        (observation.statement, observation.statement_maintenance) = match self.current_sql {
            NativeStatement::Available(text) => (
                DefinitionPayload::sql_with_grammar(&text, self.grammar),
                Some(culprit_model::StatementMaintenance::classify_for_grammar(&text, self.grammar)),
            ),
            NativeStatement::Unavailable(reason) => (DefinitionPayload::Unavailable { reason }, None),
        };
        observation
    }
}
pub struct ActivityFrame {
    pub context: ActivityContext,
    pub records: Vec<ActivityRecord>,
}
pub struct ActivityBaseline {
    pub frame: ActivityFrame,
    pub native_rows: u32,
    pub coverage: StateSourceCoverage,
    restriction: Option<Error>,
}
impl ActivityBaseline {
    pub fn into_complete(self) -> Result<ActivityFrame> {
        if let Some(error) = self.restriction {
            return Err(error);
        }
        if let Some(stop) = self.coverage.stopped {
            return Err(stop.error());
        }
        Ok(self.frame)
    }
}
impl ActivityFrame {
    pub fn validate(&self) -> Result<()> {
        NativeActivityIndex::new(self.records.iter().map(|record| &record.facts)).map(|_| ())
    }
    pub fn keys(&self) -> BTreeSet<ActivityKey> {
        self.records.iter().map(|record| record.facts.key.clone()).collect()
    }
    /// Preserve the original enrichment population. Quiet census rows must not initiate a last-SQL walk.
    pub fn sql_context_keys(&self) -> BTreeSet<ActivityKey> {
        let blocker_ids: BTreeSet<&str> = self
            .records
            .iter()
            .flat_map(|record| {
                record.facts.wait.iter().flat_map(|wait| &wait.owners).filter_map(|owner| match owner {
                    ActivityWaitOwner::Session { id, .. } => Some(id.as_str()),
                    _ => None,
                })
            })
            .collect();
        self.records
            .iter()
            .filter(|record| {
                record.can_identify_session()
                    && (record.facts.key.request.is_some()
                        || record.facts.open_transactions.is_some_and(|count| count > 0)
                        || blocker_ids.contains(record.facts.key.session.id.as_str()))
            })
            .map(|record| record.facts.key.clone())
            .collect()
    }
}

pub struct ActivityReader<R> {
    io: R,
    options: ReadOptions,
    host: String,
    port: u16,
    observed: bool,
    request_page_server_read_capability: page_server_reads::Availability,
    /// Unknown before the source is read, and then the poll doesn't ask for them.
    statement_names: bool,
    census_scope: census_scope::CensusScope,
}
impl<R> ActivityReader<R> {
    fn request_fields(&self) -> sql::RequestFields {
        sql::RequestFields {
            page_server_reads: self.request_page_server_read_capability,
            statement_names: self.statement_names,
        }
    }
}

impl<R: SqlServerSession> ActivityReader<R> {
    pub fn new(io: R, options: ReadOptions, host: String, port: u16) -> Self {
        Self {
            io,
            options,
            host,
            port,
            observed: false,
            request_page_server_read_capability: page_server_reads::Availability::Unknown,
            statement_names: false,
            census_scope: census_scope::CensusScope::Database,
        }
    }
    pub fn select_census_scope(&mut self, scope: census_scope::CensusScope) {
        self.census_scope = scope;
    }
    pub fn session(&self) -> &R {
        &self.io
    }
    pub fn connection_generation(&self) -> Option<u64> {
        self.io.connection_generation()
    }
    /// What SQL Server refused to show costs only that part of an answer. The read goes on if the refusal left it its
    /// connection, and every other error still stops it.
    fn unless_refused<T>(&self, connection: Option<u64>, read: Result<T>) -> Result<Option<T>> {
        match read {
            Err(error) if self.only_refused(connection, &error) => Ok(None),
            read => read.map(Some),
        }
    }
    fn only_refused(&self, connection: Option<u64>, error: &Error) -> bool {
        error.code == ErrorCode::PermissionDenied
            && connection.is_some()
            && connection == self.io.connection_generation()
    }
    pub fn query_count(&self) -> u32 {
        self.io.queries()
    }
    pub fn sql_limit(&self) -> u32 {
        self.options.budget.max_sql_bytes
    }
    pub async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
    pub async fn observe_census_baseline(&mut self) -> Result<ActivityBaseline> {
        let sql = sql::census_metadata(self.options.identity, self.request_fields(), &self.census_scope);
        self.read_baseline_frame(
            &sql,
            vec![
                SqlParameter::Integer(i64::from(self.options.budget.max_snapshot_rows) + 1),
                SqlParameter::Integer(self.census_scope.native_parameter()),
            ],
        )
        .await
    }
    pub async fn observe_baseline(&mut self) -> Result<ActivityBaseline> {
        let sql = sql::metadata(self.options.identity, self.request_fields());
        self.observe_metadata(&sql).await
    }
    async fn observe_blocking_baseline(
        &mut self,
        focus: &crate::activity::blocking::BlockingLookup,
        owner: &crate::local_source::Context,
    ) -> Result<ActivityBaseline> {
        if let blocking::BlockingScope::AzureDatabase = blocking::BlockingScope::resolve(owner, focus)? {
            crate::resources::reads::admission::admit_resources(&mut self.io)
                .await
                .map_err(crate::session::ReadError::into_error)?;
            return self.observe_baseline().await;
        }
        let (sql, cohort) = blocking::output_context::query(focus, self.options.identity, self.request_fields())?;
        self.read_baseline_frame(
            &sql,
            vec![
                SqlParameter::Integer(i64::from(self.options.budget.max_snapshot_rows) + 1),
                SqlParameter::Integer(CURRENT_DATABASE_SCOPE),
                SqlParameter::Text(cohort),
            ],
        )
        .await
    }
    async fn observe_metadata(&mut self, sql: &str) -> Result<ActivityBaseline> {
        self.read_baseline_frame(
            sql,
            vec![
                SqlParameter::Integer(i64::from(self.options.budget.max_snapshot_rows) + 1),
                SqlParameter::Integer(CURRENT_DATABASE_SCOPE),
            ],
        )
        .await
    }

    async fn read_frame(&mut self, sql: &str, parameters: Vec<SqlParameter>) -> Result<ActivityFrame> {
        self.read_baseline_frame(sql, parameters).await?.into_complete()
    }

    async fn read_baseline_frame(&mut self, sql: &str, parameters: Vec<SqlParameter>) -> Result<ActivityBaseline> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        let limit = self.options.budget.max_snapshot_rows;
        let rows = self.io.query(sql, parameters, limit as usize + 1).await.map_err(ReadError::into_error)?;
        if rows.len() > limit as usize + 1 {
            return Err(invalid_data());
        }
        let first = rows.first().ok_or_else(invalid_data)?;
        let (context, database_wide) = ActivityContext::observed(first, &self.host, self.port, self.options.identity)?;
        let restriction = (!database_wide).then(|| ActivityContext::visibility_error(first, &context)).transpose()?;
        let mut represented_rows = Vec::new();
        let mut native_rows = 0u32;
        let mut represented = true;
        for row in &rows {
            let (row_context, row_visible) =
                ActivityContext::observed(row, &self.host, self.port, self.options.identity)?;
            if context != row_context || database_wide != row_visible {
                return Err(CollectionStop::SourceChanged.error());
            }
            if crate::row::optional_counter(row, "session_id")?.is_none() {
                continue;
            }
            native_rows += 1;
            if native_rows > limit {
                continue;
            }
            if crate::row::optional_text(row, "session_generation")?.is_none()
                || (crate::row::optional_counter(row, "request_id")?.is_some()
                    && crate::row::optional_text(row, "request_generation")?.is_none())
            {
                represented = false;
                continue;
            }
            represented_rows.push(row);
        }
        let engine = self.io.engine();
        let mut unread_counts = Vec::new();
        let records: Vec<_> =
            crate::row::decode_rows(represented_rows, &mut unread_counts, |row| rows::record_in(row, engine))?
                .into_iter()
                .flatten()
                .collect();
        self.census_scope.validate_rows(records.iter().map(|record| &record.facts.scope))?;
        let frame = ActivityFrame { context, records };
        frame.validate()?;
        let limited = native_rows > limit;
        let complete = database_wide && represented && !limited;
        let mut coverage = StateSourceCoverage::observed(
            culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE.into(),
            frame.records.len() as u32,
            complete,
        )
        .with_unread_counts(unread_counts);
        if !database_wide {
            coverage.error_code = Some(ErrorCode::PermissionDenied);
        }
        if limited {
            coverage.stopped = Some(CollectionStop::RowLimit);
        } else if !complete {
            coverage.stopped = Some(CollectionStop::SourceUnavailable);
        }
        Ok(ActivityBaseline { frame, native_rows, coverage, restriction })
    }
    /// The selector contains keys from this frozen frame. Earlier batches are an explicit, separate enrichment.
    pub async fn enrich(
        &mut self,
        frame: &mut ActivityFrame,
        selected: &BTreeSet<ActivityKey>,
        previous_batches: bool,
        max_sql_bytes: u32,
    ) -> Result<ActivityDetailStatus> {
        self.enrich_using_policy(frame, selected, previous_batches, max_sql_bytes, sql::QueryPolicy::Activity).await
    }
    async fn enrich_using_policy(
        &mut self,
        frame: &mut ActivityFrame,
        selected: &BTreeSet<ActivityKey>,
        previous_batches: bool,
        max_sql_bytes: u32,
        policy: sql::QueryPolicy,
    ) -> Result<ActivityDetailStatus> {
        let mut status = ActivityDetailStatus::NotNeeded;
        for previous in [false, true] {
            if previous && !previous_batches {
                continue;
            }
            let targets: Vec<_> = frame
                .records
                .iter()
                .enumerate()
                .filter(|(_, record)| selected.contains(&record.facts.key))
                .filter(
                    |(_, record)| {
                        if previous { record.previous_locator.is_some() } else { record.current_locator.is_some() }
                    },
                )
                .map(|(index, _)| index)
                .collect();
            if targets.is_empty() {
                continue;
            }
            let selectors = selectors(frame, &targets, previous)?;
            let cap =
                (self.options.budget.page_bytes / (targets.len() as u32)).saturating_sub(DETAIL_METADATA_ALLOWANCE) / 3;
            let cap = cap.min(max_sql_bytes).min(self.options.budget.max_sql_bytes);
            let sql = sql::details(previous, policy);
            let result = self
                .io
                .query(&sql, vec![SqlParameter::Text(selectors), SqlParameter::Integer(i64::from(cap))], targets.len())
                .await;
            let detail_rows = match result {
                Ok(rows) => rows,
                Err(ReadError::Stopped(reason)) => return Err(reason.error()),
                Err(ReadError::Source(error)) if stops_remaining_reads(&error) => {
                    return Err(error);
                }
                Err(ReadError::Source(error)) => {
                    mark_unavailable(frame, &targets, previous);
                    return Ok(ActivityDetailStatus::Unavailable { code: error.code });
                }
            };
            match decode_details(frame, &targets, &detail_rows, cap, previous) {
                Ok(prepared) => {
                    for (index, statement, module) in prepared {
                        let record = &mut frame.records[index];
                        if let Some(code) = &mut record.facts.code
                            && let CodeContent::Module { object, .. } = &code.content
                        {
                            code.content = CodeContent::module(object.clone(), module);
                        }
                        if previous { record.previous_sql = statement } else { record.current_sql = statement }
                    }
                    status = ActivityDetailStatus::Collected;
                }
                Err(_) => {
                    mark_unavailable(frame, &targets, previous);
                    return Ok(ActivityDetailStatus::Unavailable { code: ErrorCode::QueryFailed });
                }
            }
        }
        Ok(status)
    }
}
fn mark_unavailable(frame: &mut ActivityFrame, targets: &[usize], previous: bool) {
    for &index in targets {
        let statement = NativeStatement::Unavailable(PayloadUnavailable::SourceUnavailable);
        if previous {
            frame.records[index].previous_sql = statement
        } else {
            frame.records[index].current_sql = statement
        }
    }
}
fn decode_details(
    frame: &ActivityFrame,
    targets: &[usize],
    rows: &[NativeRow],
    cap: u32,
    previous: bool,
) -> Result<Vec<(usize, NativeStatement, Option<String>)>> {
    if rows.len() != targets.len() {
        return Err(invalid_data());
    }
    let mut by_id: BTreeMap<_, _> = targets
        .iter()
        .map(|&index| {
            let key = &frame.records[index].facts.key;
            ((key.session.id.clone(), key.request.as_ref().map(|request| request.id.clone())), index)
        })
        .collect();
    if by_id.len() != targets.len() {
        return Err(invalid_data());
    }
    rows.iter()
        .map(|row| {
            let index = by_id.remove(&rows::detail_key(row, previous)?).ok_or_else(invalid_data)?;
            let record = &frame.records[index];
            let module = if previous { None } else { rows::module_name(row, record)? };
            Ok((index, rows::statement(row, record, cap, previous)?, module))
        })
        .collect()
}
pub fn selectors(frame: &ActivityFrame, targets: &[usize], previous: bool) -> Result<String> {
    let mut xml = String::from("<activity>");
    for &index in targets {
        let record = &frame.records[index];
        if previous {
            let key = &record.facts.key;
            let session = key.session.id.parse::<i32>().map_err(|_| invalid_data())?;
            let login = crate::sql_time::native_time(&key.session.generation)?;
            let locator = record.previous_locator.as_ref().ok_or_else(invalid_data)?;
            xml.push_str(&format!(
                "<row session=\"{session}\" login=\"{login}\" last_start=\"{}\" last_end=\"{}\"/>",
                locator.start, locator.end
            ));
        } else {
            xml.push_str(&format!("<row {}/>", current_selector_attributes(record)?));
        }
    }
    xml.push_str("</activity>");
    Ok(xml)
}

fn current_selector_attributes(record: &ActivityRecord) -> Result<String> {
    let key = &record.facts.key;
    let session = key.session.id.parse::<i32>().map_err(|_| invalid_data())?;
    let login = crate::sql_time::native_time(&key.session.generation)?;
    let request = key.request.as_ref().ok_or_else(invalid_data)?;
    let request_id = request.id.parse::<i32>().map_err(|_| invalid_data())?;
    let started = crate::sql_time::native_time(&request.generation)?;
    let locator = record.current_locator.as_ref().ok_or_else(invalid_data)?;
    let mut attributes = format!(
        "session=\"{session}\" login=\"{login}\" request=\"{request_id}\" started=\"{started}\" handle=\"{}\" begin=\"{}\" end=\"{}\" database=\"{}\"",
        locator.handle, locator.start, locator.end, locator.database
    );
    if let Some(CodeContent::Module { object, .. }) = record.facts.code.as_ref().map(|code| &code.content) {
        let database = object.qualifiers.get("database_id").ok_or_else(invalid_data)?;
        attributes.push_str(&format!(" module=\"{}\" module_database=\"{database}\"", object.id));
    }
    Ok(attributes)
}

impl RequestLocator {
    pub fn handle(&self) -> &str {
        &self.handle
    }
}

#[cfg(any(test, feature = "native-test-support"))]
impl<R> ActivityReader<R> {
    pub fn fixture_session_mut(&mut self) -> &mut R {
        &mut self.io
    }
    pub fn fixture_options_mut(&mut self) -> &mut ReadOptions {
        &mut self.options
    }
    pub fn fixture_parts(self) -> (R, ReadOptions) {
        (self.io, self.options)
    }
    pub fn map_fixture_session(self, transform: impl FnOnce(R) -> R) -> Self {
        Self { io: transform(self.io), ..self }
    }
    pub fn fixture_request_fields(&self) -> sql::RequestFields {
        self.request_fields()
    }
}

#[cfg(test)]
mod current_request_work_tests;

#[cfg(test)]
mod readable_secondary_recovery_tests;

#[cfg(any(test, feature = "native-test-support"))]
pub mod current_execution_profile_fixture;
#[cfg(test)]
mod tests;
