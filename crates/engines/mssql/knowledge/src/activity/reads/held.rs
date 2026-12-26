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

use crate::rights;
use crate::row::{NativeRow, invalid_data};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;

use crate::activity::MssqlActivityPoint;
use crate::statement_texts::{StatementText, WantedText, statement_texts};
use culprit_model::coverage::{UnreadAnswer, UnreadCount};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{ActivityKey, Error, ErrorCode, Result, SourceFailure, StateSourceCoverage};
use culprit_protocol::activity::{
    ActivityDetailStatus, ActivityWaitOwner, CodeContent, CodePhase, CountedSessions, MissingReason, RequestCode,
};
use culprit_protocol::activity::{ActivityFrameParticipant, ActivityIndex as NativeActivityIndex};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use std::{collections::BTreeSet, sync::Arc, time::Instant};

const DETAIL_METADATA_ALLOWANCE: u32 = 4096;
use crate::activity::reads::optional_parts::{Asker, Attempt, RefusedParts};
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
    /// The columns whose number was out of range, so the record lacks it.
    pub unread: Vec<String>,
    grammar: &'static culprit_model::dialect::GrammarProfile,
}
impl ActivityRecord {
    pub fn current_locator(&self) -> Option<&RequestLocator> {
        self.current_locator.as_ref()
    }

    fn wanted_text(&self, largest: u32) -> Option<WantedText> {
        if let Some(statement) = &self.facts.statement_identity {
            return WantedText::statement(statement, largest);
        }
        match &self.facts.code {
            // The text would be the whole procedure, and nobody knows which of its statements ran.
            Some(RequestCode { identity, content: CodeContent::Module { .. }, .. }) => Some(WantedText::name(identity)),
            Some(RequestCode { identity, .. }) => Some(WantedText::batch(identity, largest)),
            None => {
                let last = self.previous_locator.as_ref()?;
                WantedText::last_batch(&self.facts.key.session, &last.start, &last.end, largest)
            }
        }
    }

    fn take_text(&mut self, answer: StatementText) {
        let statement = match answer.text {
            Ok(text) => NativeStatement::Available(text),
            Err(reason) => NativeStatement::Unavailable(reason),
        };
        if let Some(ran) = self.current_locator.as_ref().filter(|_| self.facts.statement_identity.is_some()) {
            self.facts.code = ran.module_around(answer.module);
        } else if let Some(code) = &mut self.facts.code
            && let CodeContent::Module { object, .. } = &code.content
        {
            code.content = crate::request_work::mssql_module(object.clone(), answer.module);
        }
        if self.current_locator.is_some() { self.current_sql = statement } else { self.previous_sql = statement }
    }

    pub fn can_identify_session(&self) -> bool {
        self.facts.has_session_generation_authority()
    }
    pub fn into_redacted_point(self) -> MssqlActivityPoint {
        let mut observation = self.facts;
        if let Some(code) = observation.code.take_if(|code| code.phase != CodePhase::Running) {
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
            observation.code = Some(RequestCode { identity: code.identity, content, phase: code.phase });
            return observation;
        }
        observation.statement = match self.current_sql {
            NativeStatement::Available(text) => {
                // The command of the request can name work that its text doesn't show.
                if !observation.is_maintenance() {
                    observation.statement_maintenance =
                        Some(culprit_model::StatementMaintenance::classify_for_grammar(&text, self.grammar));
                }
                DefinitionPayload::sql_with_grammar(&text, self.grammar)
            }
            NativeStatement::Unavailable(reason) => DefinitionPayload::Unavailable { reason },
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
    pub counted: CountedSessions,
    pub coverage: StateSourceCoverage,
    restriction: Option<Error>,
}
impl ActivityBaseline {
    /// For a question that needs no session, only the proof that it reached the same server.
    fn of_nobody(owner: &crate::local_source::Context) -> Self {
        Self {
            frame: ActivityFrame { context: owner.activity.clone(), records: Vec::new() },
            native_rows: 0,
            counted: CountedSessions::default(),
            coverage: StateSourceCoverage::observed(blocking::SOURCE.into(), 0, false),
            restriction: None,
        }
    }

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
    /// What the read of the texts is given for these rows.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn text_selectors(&self, targets: &[usize], largest: u32) -> Result<String> {
        let wanted = targets.iter().map(|&index| self.records[index].wanted_text(largest));
        Ok(crate::statement_texts::selectors(&wanted.collect::<Option<Vec<_>>>().ok_or_else(invalid_data)?))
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
    /// The columns whose number was out of range, for a read that keeps all its rows in one record.
    unread: Vec<String>,
    request_page_server_read_capability: page_server_reads::Availability,
    /// Unknown before the source is read, and then the poll doesn't ask for them.
    statement_names: bool,
    memory_hint: bool,
    census_scope: census_scope::CensusScope,
    refused: Arc<RefusedParts>,
}
impl<R> ActivityReader<R> {
    /// The other reads of this connection know what this one is refused, and the other way round.
    pub fn sharing(self, refused: Arc<RefusedParts>) -> Self {
        Self { refused, ..self }
    }
    fn request_fields(&self) -> sql::RequestFields {
        sql::RequestFields {
            page_server_reads: self.request_page_server_read_capability,
            statement_names: self.statement_names,
            memory_hint: self.memory_hint,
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
            unread: Vec::new(),
            request_page_server_read_capability: page_server_reads::Availability::Unknown,
            statement_names: false,
            memory_hint: false,
            census_scope: census_scope::CensusScope::Database,
            refused: Arc::default(),
        }
    }
    pub fn select_census_scope(&mut self, scope: census_scope::CensusScope) {
        self.census_scope = scope;
    }
    /// The numbers that the one record of this read lacks. A reader serves one read, so there is no other's among them.
    fn unread_of_record(&self) -> Vec<UnreadCount> {
        crate::row::unread_counts([&self.unread])
    }
    pub fn session(&self) -> &R {
        &self.io
    }
    pub fn connection_generation(&self) -> Option<u64> {
        self.io.connection_generation()
    }
    /// Whether this is provably still the session that it was. One that doesn't say which it is proves nothing.
    ///
    /// Only then may a read go on after a statement that ran into its time limit. The driver keeps a session for that when
    /// SQL Server has confirmed the stop.
    fn still_holds(&self, connection: Option<u64>) -> bool {
        connection.is_some() && self.connection_generation() == connection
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
            Asker::Poll,
        )
        .await
    }
    pub async fn observe_baseline(&mut self) -> Result<ActivityBaseline> {
        let sql = sql::metadata(self.options.identity, self.request_fields());
        self.observe_metadata(&sql, Asker::Poll).await
    }
    async fn observe_blocking_baseline(
        &mut self,
        focus: &crate::activity::blocking::BlockingLookup,
        owner: &crate::local_source::Context,
    ) -> Result<ActivityBaseline> {
        let scope = blocking::BlockingScope::resolve(owner, focus)?;
        if !focus.waits_for_lock {
            return Ok(ActivityBaseline::of_nobody(owner));
        }
        if let blocking::BlockingScope::AzureDatabase = scope {
            crate::resources::reads::admission::admit_resources(&mut self.io)
                .await
                .map_err(crate::session::ReadError::into_error)?;
            let sql = sql::metadata(self.options.identity, self.request_fields());
            return self.observe_metadata(&sql, Asker::FollowUp).await;
        }
        let (sql, cohort) = blocking::output_context::query(focus, self.options.identity, self.request_fields())?;
        self.read_baseline_frame(
            &sql,
            vec![
                SqlParameter::Integer(i64::from(self.options.budget.max_snapshot_rows) + 1),
                SqlParameter::Integer(CURRENT_DATABASE_SCOPE),
                SqlParameter::Text(cohort),
            ],
            Asker::FollowUp,
        )
        .await
    }
    async fn observe_metadata(&mut self, sql: &str, asker: Asker) -> Result<ActivityBaseline> {
        self.read_baseline_frame(
            sql,
            vec![
                SqlParameter::Integer(i64::from(self.options.budget.max_snapshot_rows) + 1),
                SqlParameter::Integer(CURRENT_DATABASE_SCOPE),
            ],
            asker,
        )
        .await
    }

    async fn read_frame(&mut self, sql: &str, parameters: Vec<SqlParameter>) -> Result<ActivityFrame> {
        self.read_baseline_frame(sql, parameters, Asker::FollowUp).await?.into_complete()
    }

    async fn read_baseline_frame(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        asker: Asker,
    ) -> Result<ActivityBaseline> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        let limit = self.options.budget.max_snapshot_rows;
        let most = limit as usize + 1;
        let known = self.refused.clone();
        let mut attempt = Attempt::new(sql, &known, asker, Instant::now());
        let rows = loop {
            match self.io.query(&attempt.statement(), parameters.clone(), most).await.map_err(ReadError::into_error) {
                Ok(rows) => break rows,
                Err(error) if attempt.leaves_out_what(&error) => {}
                Err(error) => return Err(error),
            }
        };
        if rows.len() > limit as usize + 1 {
            return Err(invalid_data());
        }
        let first = rows.first().ok_or_else(invalid_data)?;
        let (context, database_wide) = ActivityContext::observed(first, &self.host, self.port, self.options.identity)?;
        let without_transactions = attempt.answered(database_wide);
        let restriction = (!database_wide).then(|| ActivityContext::visibility_error(first, &context)).transpose()?;
        let restriction = match restriction {
            // An empty answer would look as if nobody were there.
            Some(sees_only_itself) if without_transactions.is_some() => return Err(sees_only_itself),
            restriction => restriction,
        };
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
        let records = represented_rows
            .into_iter()
            .filter_map(|row| rows::request(row, engine).transpose())
            .collect::<Result<Vec<_>>>()?;
        let unread_counts = crate::row::unread_counts(records.iter().map(|record| &record.unread));
        self.census_scope.validate_rows(records.iter().map(|record| &record.facts.scope))?;
        let frame = ActivityFrame { context, records };
        frame.validate()?;
        let limited = native_rows > limit;
        if limited {
            native_rows = counted_rows(first, sql::ROWS_IN_SCOPE)?.map_or(native_rows, |rows| rows.max(native_rows));
        }
        let complete = database_wide && represented && !limited;
        let mut coverage = StateSourceCoverage::observed(
            culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE.into(),
            frame.records.len() as u32,
            complete,
        )
        .with_unread_counts(unread_counts);
        if !frame.records.is_empty() {
            let refused = without_transactions.clone().map(Box::new).map(UnreadAnswer::Refused);
            coverage = coverage.with_unread_transactions(refused);
        }
        if !database_wide {
            coverage = coverage.with_failure(Some(SourceFailure::missing(rights::STATE)));
        }
        if limited {
            coverage.stopped = Some(CollectionStop::RowLimit);
        } else if !complete {
            coverage.stopped = Some(CollectionStop::SourceUnavailable);
        }
        let counted = CountedSessions {
            // The request can wait for another reason than a lock, so that kind has no count of its own.
            waiting_for_lock: None,
            waiting: counted_rows(first, sql::ROWS_WAITING)?,
            running: counted_rows(first, sql::ROWS_RUNNING)?,
            // Without its transactions the server also leaves out sessions that have one here and are in another database.
            idle_in_transaction: match without_transactions {
                Some(_) => None,
                None => counted_rows(first, sql::ROWS_IDLE_IN_TRANSACTION)?,
            },
        };
        Ok(ActivityBaseline { frame, native_rows, counted, coverage, restriction })
    }
    /// Adds the texts of the selected rows of this frame: of a request its statement, or the batch that SQL Server names no
    /// statement of, and of an idle session its last batch, if the caller asks for those. One query reads all of them.
    pub async fn enrich(
        &mut self,
        frame: &mut ActivityFrame,
        selected: &BTreeSet<ActivityKey>,
        previous_batches: bool,
        max_sql_bytes: u32,
    ) -> Result<ActivityDetailStatus> {
        let targets = self.wanted_texts(frame, selected, previous_batches, max_sql_bytes)?;
        if targets.is_empty() {
            return Ok(ActivityDetailStatus::NotNeeded);
        }
        let connection = self.connection_generation();
        let failed = self.take_texts(frame, targets).await?;
        // A refusal costs only the texts. Whoever needs the same session for the rest checks that there.
        if failed == Some(MissingReason::NotInTime) && !self.still_holds(connection) {
            return Err(CollectionStop::TimedOut.error());
        }
        Ok(match failed {
            Some(reason) => ActivityDetailStatus::Unavailable { code: reason.code() },
            None => ActivityDetailStatus::Collected,
        })
    }

    /// The texts as the last question of a view, also those of sessions that wait for their next statement. Nothing comes
    /// after it, so it costs only the texts, even if its session ends with it.
    pub async fn enrich_last(
        &mut self,
        frame: &mut ActivityFrame,
        selected: &BTreeSet<ActivityKey>,
        max_sql_bytes: u32,
    ) -> Result<Option<MissingReason>> {
        let targets = self.wanted_texts(frame, selected, true, max_sql_bytes)?;
        self.take_texts(frame, targets).await
    }

    async fn take_texts(
        &mut self,
        frame: &mut ActivityFrame,
        targets: Vec<(usize, WantedText)>,
    ) -> Result<Option<MissingReason>> {
        let (rows, wanted): (Vec<_>, Vec<_>) = targets.into_iter().unzip();
        let read = statement_texts(&mut self.io, &wanted).await?;
        for (index, answer) in rows.into_iter().zip(read.texts) {
            frame.records[index].take_text(answer);
        }
        Ok(read.failed)
    }

    /// The texts that these rows need, each with the position of its row.
    fn wanted_texts(
        &self,
        frame: &ActivityFrame,
        selected: &BTreeSet<ActivityKey>,
        previous_batches: bool,
        max_sql_bytes: u32,
    ) -> Result<Vec<(usize, WantedText)>> {
        let needs_a_text = |record: &ActivityRecord| {
            selected.contains(&record.facts.key)
                && (record.current_locator.is_some() || previous_batches && record.previous_locator.is_some())
        };
        let targets = frame.records.iter().enumerate().filter(|(_, record)| needs_a_text(record)).collect::<Vec<_>>();
        let share = self.options.budget.page_bytes / (targets.len().max(1) as u32);
        let cap = share.saturating_sub(DETAIL_METADATA_ALLOWANCE) / 3;
        let cap = cap.min(max_sql_bytes).min(self.options.budget.max_sql_bytes);
        let wanted = targets.into_iter().map(|(index, record)| Some((index, record.wanted_text(cap)?)));
        wanted.collect::<Option<Vec<_>>>().ok_or_else(invalid_data)
    }
}

/// How many rows the server had for a read that took only the first of them. Not every read counts them.
fn counted_rows(row: &NativeRow, counted: &str) -> Result<Option<u32>> {
    if !row.columns().any(|(name, _)| name == counted) {
        return Ok(None);
    }
    let rows = u32::try_from(crate::row::integer(row, counted)?).map_err(|_| invalid_data())?;
    Ok(Some(rows.min(culprit_protocol::activity::MAX_ACTIVITY_NATIVE_ROWS)))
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
