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

use crate::resources::reads::{admission::admit_resources, instance_admission::admit_instance_resources};
use crate::rights;
use crate::row::{NativeRow, invalid_data};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;

use crate::activity::MssqlActivityPoint;
use crate::statement_texts::{StatementText, StatementTexts, WantedText, statement_texts, texts_by_handle};
use culprit_model::coverage::{HiddenRows, QueryMemoryGap, SourcePart, UnfitRows, UnreadCount};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{ActivityKey, Error, ErrorCode, Result, SourceFailure, StateSourceCoverage};
use culprit_protocol::activity::{
    ActivityDetailStatus, ActivityWaitOwner, CodeContent, CodePhase, CountedSessions, MissingReason, RequestCode,
};
use culprit_protocol::activity::{ActivityFrameParticipant, ActivityIndex as NativeActivityIndex, fitting_rows};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use std::collections::BTreeSet;

const DETAIL_METADATA_ALLOWANCE: u32 = 4096;
use crate::activity::reads::query_memory::{self, Reservations};
use crate::activity::reads::roster::{self, Roster, SessionNumber};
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
            Some(RequestCode { identity, content: CodeContent::Module { .. }, .. }) => WantedText::name(identity),
            Some(RequestCode { identity, .. }) => WantedText::batch(identity, largest),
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
                    CodeContent::Batch { text: culprit_mssql_portable::refused_batch::batch_payload(&text) }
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
    /// Also of those who have no row here.
    pub reservations: Reservations,
    /// Those that belong to this poll and have no row here.
    left_out: BTreeSet<SessionNumber>,
    /// Who stood in the chain that this poll was asked about, in the list of everybody.
    chain: BTreeSet<SessionNumber>,
    restriction: Option<Error>,
}
impl ActivityBaseline {
    /// For a question that needs no session, only the proof that it reached the same server.
    fn of_nobody(owner: &crate::local_source::Context) -> Self {
        Self {
            frame: ActivityFrame { context: owner.activity.clone(), records: Vec::new() },
            native_rows: 0,
            counted: CountedSessions::default(),
            coverage: blocking::asked_for(0),
            reservations: Reservations::default(),
            left_out: BTreeSet::new(),
            chain: BTreeSet::new(),
            restriction: None,
        }
    }

    fn observed(
        context: ActivityContext,
        records: Vec<ActivityRecord>,
        native_rows: u32,
        limited: bool,
        restriction: Option<Error>,
        unfit_before: &[UnfitRows],
    ) -> Result<Self> {
        // The server writes each login time with seven digits, so the later one is the larger text.
        let mut fitting = fitting_rows(records, |record| Some(&record.facts), str::cmp)?;
        unfit_before.iter().for_each(|rows| rows.add_to(&mut fitting.unfit));
        let unread_counts = crate::row::unread_counts(fitting.rows.iter().map(|record| &record.unread));
        let frame = ActivityFrame { context, records: fitting.rows };
        frame.validate()?;
        let mut coverage = StateSourceCoverage::collected(
            culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE.into(),
            frame.records.len() as u32,
        )
        .with_unread_counts(unread_counts)
        .with_unfit_rows(fitting.unfit);
        if restriction.is_some() {
            coverage = coverage.with_failure(Some(SourceFailure::missing(rights::STATE.named)));
            coverage.stopped = Some(CollectionStop::SourceUnavailable);
        }
        if limited {
            coverage = coverage.with_part(Some(SourcePart::FirstRows { of: None }));
        }
        let (counted, reservations) = (CountedSessions::default(), Reservations::default());
        let unknown = fitting.unknown_sessions.iter();
        let (left_out, chain) = (unknown.filter_map(|session| session.id.parse().ok()).collect(), BTreeSet::new());
        Ok(Self { frame, native_rows, counted, coverage, reservations, left_out, chain, restriction })
    }

    pub fn into_complete(self) -> Result<ActivityFrame> {
        if let Some(error) = self.restriction {
            return Err(error);
        }
        if let Some(stop) = self.coverage.stopped {
            return Err(stop.error());
        }
        if !self.coverage.unfit_rows.is_empty() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(self.frame)
    }
}
impl ActivityFrame {
    pub fn validate(&self) -> Result<()> {
        NativeActivityIndex::new(self.records.iter().map(|record| &record.facts)).map(|_| ())
    }
    /// The statement that reads the texts of these rows, and what it is given.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn asks_for_texts(&self, targets: &[usize], largest: u32) -> Result<(String, Vec<SqlParameter>)> {
        let wanted = targets.iter().map(|&index| self.records[index].wanted_text(largest));
        let wanted = wanted.collect::<Option<Vec<_>>>().ok_or_else(invalid_data)?;
        Ok(crate::statement_texts::question_by_handle(&wanted))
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
    /// The rows that were left out because they can't be true.
    unfit: Vec<UnfitRows>,
    /// What the login may not see of that record.
    hidden: Option<HiddenRows>,
    request_page_server_read_capability: page_server_reads::Availability,
    census_scope: census_scope::CensusScope,
    asks_for_a_replica: bool,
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
            unfit: Vec::new(),
            hidden: None,
            request_page_server_read_capability: page_server_reads::Availability::Unknown,
            census_scope: census_scope::CensusScope::Database,
            asks_for_a_replica: false,
        }
    }

    /// What the connection asked the server for. The poll says it if the server gave something else.
    pub fn asking_for_a_replica(self, asks_for_a_replica: bool) -> Self {
        Self { asks_for_a_replica, ..self }
    }
    pub fn select_census_scope(&mut self, scope: census_scope::CensusScope) {
        self.census_scope = scope;
    }
    /// The numbers that the one record of this read lacks. A reader serves one read, so there is no other's among them.
    fn unread_of_record(&self) -> Vec<UnreadCount> {
        crate::row::unread_counts([&self.unread])
    }
    /// What one read asked about one request or a few can't be told from a list without all of their rows.
    fn has_every_row(&self) -> Result<()> {
        if self.unfit.is_empty() {
            Ok(())
        } else {
            Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
        }
    }
    pub fn session(&self) -> &R {
        &self.io
    }
    #[cfg(test)]
    pub fn session_mut(&mut self) -> &mut R {
        &mut self.io
    }
    pub fn connection_generation(&self) -> Option<u64> {
        self.io.connection_generation()
    }
    fn still_holds(&self, connection: Option<u64>) -> bool {
        self.io.still_holds(connection)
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
        let details = sql::chosen_sessions(self.options.identity, self.request_page_server_read_capability);
        self.observe_sessions(Some(self.options.identity), &details, None, None).await
    }
    pub async fn observe_baseline(&mut self) -> Result<ActivityBaseline> {
        let details = sql::chosen_sessions(self.options.identity, self.request_page_server_read_capability);
        self.observe_sessions(None, &details, None, None).await
    }
    /// Each optional investigation checks the current load on its own verified connection.
    async fn admit_investigation(&mut self, owner: &crate::local_source::Context) -> Result<()> {
        owner.check_transport(self.connection_generation())?;
        if owner.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            admit_resources(&mut self.io).await
        } else {
            admit_instance_resources(&mut self.io).await
        }
        .map_err(ReadError::into_error)?;
        owner.check_transport(self.connection_generation())
    }

    async fn observe_blocking_baseline(
        &mut self,
        focus: &crate::activity::blocking::BlockingLookup,
        owner: &crate::local_source::Context,
    ) -> Result<ActivityBaseline> {
        let scope = blocking::BlockingScope::resolve(owner, focus)?;
        self.admit_investigation(owner).await?;
        if !focus.waits_for_lock {
            return Ok(ActivityBaseline::of_nobody(owner));
        }
        let asked = super::session_id(&focus.origin.as_origin().actor.session.id, invalid_data)?;
        let asked = Some(SessionNumber::try_from(asked).map_err(|_| invalid_data())?);
        let (identity, reads) = (self.options.identity, self.request_page_server_read_capability);
        if let blocking::BlockingScope::AzureDatabase = scope {
            return self.observe_sessions(None, &sql::chosen_sessions(identity, reads), asked, None).await;
        }
        let (details, cohort) = blocking::output_context::query(focus, identity, reads)?;
        self.observe_sessions(None, &details, asked, Some(SqlParameter::Text(cohort))).await
    }

    /// Asks who is there, picks the sessions that matter most, and asks for their details. For a question about the chain
    /// in front of one session, those that matter are the ones that can take part in it.
    async fn observe_sessions(
        &mut self,
        connections: Option<IdentityDetail>,
        details: &str,
        asked: Option<SessionNumber>,
        cohort: Option<SqlParameter>,
    ) -> Result<ActivityBaseline> {
        let (limit, scope) = (self.options.budget.max_snapshot_rows as usize, self.census_scope.native_parameter());
        let everybody = self.ask(&roster::query(connections), vec![SqlParameter::Integer(scope)], 1).await?;
        let roster = Roster::read(everybody.first().ok_or_else(invalid_data)?, self.census_scope.is_database())?;
        let chosen = match asked {
            Some(session) => roster.choose_chain(session, limit),
            None => roster.choose(limit),
        };
        // Some of them can have begun another request by now, and the limit must not cut off what was asked for.
        let most = 2 * limit;
        let whom = SqlParameter::Text(chosen.parameter());
        let mut parameters = vec![SqlParameter::Integer(most as i64), SqlParameter::Integer(scope), whom];
        parameters.extend(cohort);
        let rows = self.io.query(details, parameters, most).await.map_err(ReadError::into_error)?;
        let (context, restriction) = self.context_of(&rows)?;
        let restriction = match restriction {
            // An empty answer would look as if nobody were there.
            Some(sees_only_itself) if roster.unread_transactions().is_some() => return Err(sees_only_itself),
            restriction => restriction,
        };
        let engine = self.io.engine();
        let records = chosen
            .rows(&rows)?
            .into_iter()
            .filter_map(|(row, presence)| rows::polled(&row, &presence, engine).transpose())
            .collect::<Result<Vec<_>>>()?;
        self.census_scope.validate_rows(records.iter().map(|record| &record.facts.scope))?;
        let native_rows = chosen.in_scope.min(culprit_protocol::activity::MAX_ACTIVITY_NATIVE_ROWS as usize) as u32;
        let unread = roster.unread_transactions().filter(|_| !records.is_empty()).cloned();
        let (is_cut_off, unfit) = (chosen.is_cut_off, roster.unfit_rows());
        let mut baseline = ActivityBaseline::observed(context, records, native_rows, is_cut_off, restriction, unfit)?;
        baseline.coverage = baseline.coverage.with_unread_transactions(unread);
        baseline.counted = chosen.counted;
        baseline.left_out.extend(chosen.left_out);
        baseline.chain = chosen.chain;
        baseline.reservations = roster.reservations();
        Ok(baseline)
    }

    /// Asks in which queues the requests had memory or waited for some, if somebody in this frame waits. It has to be the
    /// last question of a read, so that a refusal or a stop costs only this answer. If no time is left, nobody is asked.
    pub async fn ask_memory_queues_last(
        &mut self,
        frame: &mut ActivityFrame,
        seen: Reservations,
        has_time: bool,
    ) -> Result<Option<QueryMemoryGap>> {
        if !query_memory::is_awaited(&frame.records) {
            return Ok(None);
        }
        let of_azure_database = frame.context.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
        let answer = if has_time {
            self.io.query(&query_memory::query(), Vec::new(), 1).await.map_err(ReadError::into_error)
        } else {
            Err(CollectionStop::TimedOut.error())
        };
        query_memory::give_queues(&mut frame.records, seen, answer, of_azure_database)
    }

    /// The rows of requests that the caller names itself.
    async fn read_frame(&mut self, sql: &str, parameters: Vec<SqlParameter>) -> Result<ActivityFrame> {
        let limit = self.options.budget.max_snapshot_rows as usize;
        let rows = self.ask(sql, parameters, limit + 1).await?;
        let (context, restriction) = self.context_of(&rows)?;
        let engine = self.io.engine();
        let mut records =
            rows.iter().filter_map(|row| rows::request(row, engine).transpose()).collect::<Result<Vec<_>>>()?;
        let (native_rows, limited) = (records.len() as u32, records.len() > limit);
        records.truncate(limit);
        ActivityBaseline::observed(context, records, native_rows, limited, restriction, &[])?.into_complete()
    }

    /// The first question of this reader, which observes only once.
    async fn ask(&mut self, sql: &str, parameters: Vec<SqlParameter>, most: usize) -> Result<Vec<NativeRow>> {
        if std::mem::replace(&mut self.observed, true) {
            return Err(invalid_data());
        }
        let rows = self.io.query(sql, parameters, most).await.map_err(ReadError::into_error)?;
        if rows.len() > most { Err(invalid_data()) } else { Ok(rows) }
    }

    /// The server that all these rows are from, and what its login may not see.
    fn context_of(&self, rows: &[NativeRow]) -> Result<(ActivityContext, Option<Error>)> {
        let observed = |row| ActivityContext::observed(row, &self.host, self.port, self.options.identity);
        let first = rows.first().ok_or_else(invalid_data)?;
        let (context, database_wide) = observed(first)?;
        for row in rows {
            if observed(row)? != (context.clone(), database_wide) {
                return Err(CollectionStop::SourceChanged.error());
            }
        }
        let restriction = (!database_wide).then(|| ActivityContext::visibility_error(first, &context)).transpose()?;
        Ok((context, restriction))
    }
    /// Adds the texts of the selected requests of this frame: the statement of each, or the batch that SQL Server names no
    /// statement of. One query reads all of them, and it needs no page of tempdb.
    pub async fn enrich(
        &mut self,
        frame: &mut ActivityFrame,
        selected: &BTreeSet<ActivityKey>,
        max_sql_bytes: u32,
    ) -> Result<ActivityDetailStatus> {
        let targets = self.wanted_texts(frame, selected, false, max_sql_bytes)?;
        if targets.wanted.is_empty() {
            return Ok(ActivityDetailStatus::NotNeeded);
        }
        let connection = self.connection_generation();
        let read = texts_by_handle(&mut self.io, &targets.wanted).await?;
        let failed = targets.attach(frame, read);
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
        let read = statement_texts(&mut self.io, &targets.wanted).await?;
        Ok(targets.attach(frame, read))
    }

    /// Share a single page across the selected texts. Allow for native metadata and UTF-8 expansion.
    fn text_byte_limit(&self, count: usize) -> u32 {
        const UTF8_EXPANSION: u32 = 3;
        let budget = &self.options.budget;
        let share = budget.page_bytes.min(budget.total_bytes) / count.max(1) as u32;
        let available = share.saturating_sub(DETAIL_METADATA_ALLOWANCE) / UTF8_EXPANSION;
        available.min(budget.max_sql_bytes)
    }

    /// The texts that these rows need, each with the position of its row.
    fn wanted_texts(
        &self,
        frame: &ActivityFrame,
        selected: &BTreeSet<ActivityKey>,
        previous_batches: bool,
        max_sql_bytes: u32,
    ) -> Result<RowTexts> {
        let needs_a_text = |record: &ActivityRecord| {
            selected.contains(&record.facts.key)
                && (record.current_locator.is_some() || previous_batches && record.previous_locator.is_some())
        };
        let targets = frame.records.iter().enumerate().filter(|(_, record)| needs_a_text(record)).collect::<Vec<_>>();
        let cap = self.text_byte_limit(targets.len()).min(max_sql_bytes);
        let wanted = targets.into_iter().map(|(index, record)| Some((index, record.wanted_text(cap)?)));
        let (rows, wanted) = wanted.collect::<Option<Vec<_>>>().ok_or_else(invalid_data)?.into_iter().unzip();
        Ok(RowTexts { rows, wanted })
    }
}

/// Each selected row keeps its original position even when a caller adds recorded participants.
struct RowTexts {
    rows: Vec<usize>,
    wanted: Vec<WantedText>,
}

impl RowTexts {
    fn attach(self, frame: &mut ActivityFrame, read: StatementTexts) -> Option<MissingReason> {
        for (index, answer) in self.rows.into_iter().zip(read.texts) {
            frame.records[index].take_text(answer);
        }
        read.failed
    }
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
    pub fn fixture_page_server_reads(&self) -> page_server_reads::Availability {
        self.request_page_server_read_capability
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod current_execution_profile_fixture;
#[cfg(test)]
mod tests;
