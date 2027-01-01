//! Held Query Store history reader. The connection, native rows, interval cursor and recheck have one owner.
mod cursor;
mod definitions;
pub use definitions::read_bodies;
mod description;
pub mod discovery;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(any(test, feature = "native-test-support"))]
pub mod state_fixture;
use super::{catalog_sql as sql, intervals, layout::NativeLayout, page_server::Availability, variants_sql};
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::database_identity::acquisition::DatabaseAcquisition;
use crate::dataset::PlainSubject;
use crate::local_source::Detail;
use crate::query_store::definitions::{LOOKUP_RIGHT, OBJECT_LOOKUP, OBJECT_NAME};
use crate::query_store::fragment::QueryStoreFragment;
use crate::query_store::history::{HistoryMetadata, HistoryPage, HistoryRecheck, HistoryRow, ObservedGroups};
use crate::query_store::{QUERY_STORE, QueryStoreReadMode};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, Hidden, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats, WithoutRights,
};
use crate::resources::{instance::pressure::instance_pressure_sql, reads::sql as resources};
use crate::rights;
use crate::row::{NativeRow, invalid_data as malformed};
use crate::safety::{Admission, DeclaredSql};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use chrono::{DateTime, Utc};
use culprit_model::Result;
use culprit_protocol::query_definitions::hydration::HistoryDefinitions;
use culprit_protocol::{
    CollectionBudget, CollectionStop, RecipePurpose, SourceShutdown, TelemetryStream, recipes::RecipeSubject,
    wait_semantics::WaitCaptureState,
};
use cursor::Cursor;
pub use description::settings;

/// What each plan of one interval did and waited for, with the texts of the queries and the plans.
pub struct QueryHistory;

impl DeclaredRecipe for QueryHistory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.query-history"),
        version: 12,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[PartWithRights {
            rights: rights::DEFINITION,
            hides: &[Hidden::Column(OBJECT_NAME)],
            lacks: &[Lacking::Field(OBJECT_NAME), Lacking::Field(OBJECT_LOOKUP), Lacking::Field(LOOKUP_RIGHT)],
        }],
        limit: CaptureLimit::Inclusive(bounded_budget),
        // An interval with more than 10,000 plans stays a gap: the read ends at its limit, and neither a heavy nor a failing
        // statement opens an incident from it. The largest size of the measurement is such an interval.
        cost: Cost::ApprovedUnmeasured(
            "an interval with very many plans has no complete answer, so its cost isn't known",
        ),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        fixture::recorded::stores()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "key": { "kind": "duration" }, "average": 1000.0, "maximum": { "value": "1000" } })
    }
}

impl OwnRead for QueryHistory {
    const SELECTS: Selects = Selects::QueryHistory;
    const SOURCES: &'static [&'static str] = &[QUERY_STORE.name];
    const READER: Reader = Reader::QueryHistory;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        page_rows: requested.page_rows.min(500),
        page_bytes: requested.page_bytes.min(8 * 1024 * 1024),
        total_bytes: requested.total_bytes.min(64 * 1024 * 1024),
        max_queries: requested.max_queries.min(128),
        max_pages: requested.max_pages.min(32),
        max_sql_bytes: requested.max_sql_bytes.min(256 * 1024),
        max_plan_bytes: requested.max_plan_bytes.min(2 * 1024 * 1024),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_500),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

/// The scheduler finds intervals and fetches definitions under the policy of the history, so their statements are here.
fn statements() -> Vec<String> {
    let mut statements = vec![
        resources::DATABASE.latest(),
        instance_pressure_sql(),
        crate::query_store::intervals::CLOCK.to_owned(),
        intervals::page_sql(false),
        intervals::page_sql(true),
        intervals::exact_sql(),
        sql::options(),
        sql::MAX_PLAN.to_owned(),
        sql::REPLICAS.to_owned(),
    ];
    statements.extend(sql::definitions::templates());
    for (partitioned, step) in [
        (false, sql::HistoryStep::First),
        (false, sql::HistoryStep::Continue),
        (true, sql::HistoryStep::First),
        (true, sql::HistoryStep::Continue),
    ] {
        let mut layout = NativeLayout {
            edition: crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
            tempdb: false,
            log_bytes: false,
            page_server_reads: Availability::Unknown,
            waits: true,
            variants: variants_sql::Availability::Readable,
            mode: QueryStoreReadMode::ReadWrite,
            partitioned,
        };
        statements.push(sql::waits(step, &layout));
        for (tempdb, log_bytes) in [(false, false), (true, false), (false, true), (true, true)] {
            layout.tempdb = tempdb;
            layout.log_bytes = log_bytes;
            for availability in
                [Availability::Available, Availability::NotApplicable, Availability::Unavailable, Availability::Unknown]
            {
                layout.page_server_reads = availability;
                statements.push(sql::runtime(step, &layout));
            }
        }
    }
    statements
}

async fn acquire(session: &mut impl SqlServerSession, host: &str, port: u16) -> Result<DatabaseAcquisition> {
    if let Some(guard) = session.read_binding() {
        guard.ensure_active()?;
    }
    let acquisition = DatabaseAcquisition::read(session, host, port).await?;
    if let Some(guard) = session.read_binding() {
        guard.bind_server(&acquisition.owner()?, acquisition.unplaced().as_ref(), session.connection_generation())?;
    }
    acquisition.admit(session).await?;
    Ok(acquisition)
}

async fn recheck_owner(
    session: &mut impl SqlServerSession,
    acquisition: &DatabaseAcquisition,
    host: &str,
    port: u16,
) -> Result<culprit_protocol::NativeReadContext> {
    let after = acquisition.recheck(session, host, port).await?;
    let completed = acquisition.completed(&after)?;
    if let Some(guard) = session.read_binding() {
        guard.verify_server(&completed, after.unplaced().as_ref(), session.connection_generation())?;
    }
    Ok(completed)
}

/// An exact requested interval and the budget admitted for all its streams.
pub struct HistorySelection {
    bounds: (DateTime<Utc>, DateTime<Utc>),
    budget: CollectionBudget,
    definitions: Option<HistoryDefinitions>,
}

impl HistorySelection {
    pub fn new(from: &str, until: &str, budget: CollectionBudget) -> Result<Self> {
        budget.validate()?;
        let bounds = culprit_protocol::collector_fleet::bounded_history_bounds(
            from,
            until,
            culprit_protocol::MAX_HISTORY_WINDOW_SECONDS,
            || culprit_model::Error::invalid(culprit_model::t!("collection.invalid_interval")),
        )?;
        Ok(Self { bounds, budget, definitions: None })
    }
    pub fn with_definitions(mut self, definitions: HistoryDefinitions) -> Self {
        self.definitions = Some(definitions);
        self
    }
    pub fn budget(&self) -> &CollectionBudget {
        &self.budget
    }
}

pub struct HistoryRead<R> {
    request: HistorySelection,
    host: String,
    port: u16,
    session: R,
    description: Option<description::Description>,
    definitions: definitions::Definitions,
    runtime: Cursor,
    waits: Cursor,
    /// The wait rows can't be added up, so the interval has runtime rows only.
    waits_missing: bool,
}

struct PageQuery {
    sql: String,
    parameters: Vec<SqlParameter>,
}

impl<R: SqlServerSession> HistoryRead<R> {
    pub fn new(session: R, request: HistorySelection, host: String, port: u16) -> Self {
        Self {
            request,
            host,
            port,
            session,
            description: None,
            definitions: definitions::Definitions::default(),
            runtime: Cursor::default(),
            waits: Cursor::default(),
            waits_missing: false,
        }
    }
    fn check_connection(&self) -> Result<()> {
        if let Some(guard) = self.session.read_binding() {
            guard.check_connection(self.session.connection_generation())?;
        }
        Ok(())
    }

    async fn admitted(&mut self) -> std::result::Result<(), ReadError> {
        self.check_connection()?;
        self.description
            .as_ref()
            .ok_or_else(malformed)?
            .acquisition
            .admit(&mut self.session)
            .await
            .map_err(ReadError::Source)
    }
    async fn page(
        &mut self,
        stream: TelemetryStream,
        token: Option<&str>,
    ) -> std::result::Result<HistoryPage, ReadError> {
        if matches!(stream, TelemetryStream::QueryDefinitions | TelemetryStream::PlanDefinitions) {
            self.check_connection()?;
            let description = self.description.as_ref().ok_or_else(malformed)?;
            return self.definitions.page(&mut self.session, description, &self.request.budget, stream, token).await;
        }
        if self.definitions.is_frozen() {
            return Err(malformed().into());
        }
        let description = self.description.as_ref().ok_or_else(malformed)?;
        if stream == TelemetryStream::QueryWaits
            && description.history.settings.wait_capture == WaitCaptureState::Unavailable
        {
            return Ok(HistoryPage::Stopped(CollectionStop::SourceUnavailable));
        }
        let query = self.prepare_page(stream, token)?;
        self.admitted().await?;
        let rows = self.session.query(&query.sql, query.parameters, self.request.budget.page_rows as usize + 1).await?;
        self.finish_page(stream, &rows).map_err(ReadError::Source)
    }

    fn prepare_page(&self, stream: TelemetryStream, token: Option<&str>) -> Result<PageQuery> {
        let description = self.description.as_ref().ok_or_else(malformed)?;
        let interval = description.history.interval.native_id.parse().map_err(|_| malformed())?;
        let mut parameters =
            vec![SqlParameter::Integer(i64::from(self.request.budget.page_rows) + 1), SqlParameter::Integer(interval)];
        let layout = &description.history.settings.layout;
        let upper = description.plan_upper_bound;
        let sql = match stream {
            TelemetryStream::QueryRuntime => sql::runtime(self.runtime.bind(token, upper, &mut parameters)?, layout),
            TelemetryStream::QueryWaits => sql::waits(self.waits.bind(token, upper, &mut parameters)?, layout),
            _ => return Err(malformed()),
        };
        Ok(PageQuery { sql, parameters })
    }

    fn finish_page(&mut self, stream: TelemetryStream, rows: &[NativeRow]) -> Result<HistoryPage> {
        let description = self.description.as_ref().ok_or_else(malformed)?;
        let cursor = match stream {
            TelemetryStream::QueryRuntime => &mut self.runtime,
            TelemetryStream::QueryWaits => &mut self.waits,
            _ => return Err(malformed()),
        };
        let page = match cursor.inspect(rows, description, self.request.budget.page_rows as usize) {
            // One plan has more rows than a page. Only a whole count can be exported.
            Err(error)
                if stream == TelemetryStream::QueryWaits
                    && CollectionStop::from_error(&error) == CollectionStop::RowLimit =>
            {
                return Ok(self.without_waits());
            }
            page => page?,
        };
        let mut records = Vec::with_capacity(page.len());
        for row in &rows[..page.len()] {
            let measurement = crate::query_store::fragment::decode(row, stream, Default::default())?;
            let referent = self.definitions.reference(row, &measurement)?;
            if matches!(&measurement, QueryStoreFragment::QueryRuntime(runtime)
                if runtime.page_server_reads.as_ref().is_none_or(|statistics| statistics.availability != description.history.settings.layout.page_server_reads))
            {
                return Ok(HistoryPage::Stopped(CollectionStop::SourceChanged));
            }
            if !measurement.is_valid() || !referent.is_valid() {
                return Err(malformed());
            }
            match records.last_mut() {
                Some(HistoryRow::Fragment { measurement: count, .. }) if count.is_same_count(&measurement) => {
                    if !count.add(measurement) {
                        return if stream == TelemetryStream::QueryWaits {
                            Ok(self.without_waits())
                        } else {
                            Err(malformed())
                        };
                    }
                }
                _ => records.push(HistoryRow::Fragment { measurement, referent }),
            }
        }
        Ok(match cursor.accept(stream, &description.history.interval.native_id, page) {
            Ok(next_cursor) => HistoryPage::Page { records, next_cursor },
            Err(reason) => HistoryPage::Stopped(reason),
        })
    }

    /// Ends the wait rows, so that the runtime rows stay usable. The recheck names the gap.
    fn without_waits(&mut self) -> HistoryPage {
        self.waits_missing = true;
        self.waits.drain();
        HistoryPage::Page { records: Vec::new(), next_cursor: None }
    }

    fn retire_observation(&mut self) {
        self.description = None;
        self.waits_missing = false;
        self.definitions = definitions::Definitions::default();
        self.runtime = Cursor::default();
        self.waits = Cursor::default();
    }
    pub fn session(&self) -> &R {
        &self.session
    }
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn has_observed_runtime_groups(&self) -> bool {
        self.runtime.drained_groups().is_some_and(|groups| !groups.is_empty())
    }

    pub async fn observe(&mut self) -> Result<HistoryMetadata> {
        self.retire_observation();
        let acquisition = acquire(&mut self.session, &self.host, self.port).await?;
        let description = description::read(&mut self.session, self.request.bounds, acquisition).await?;
        let header = description.history.clone();
        if let Some(index) = &self.request.definitions {
            self.definitions.use_index(index.clone(), header.owner.clone())?;
        }
        self.description = Some(description);
        Ok(header)
    }
    pub async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<HistoryPage> {
        self.page(stream, cursor).await.map_err(ReadError::into_error)
    }
    pub async fn recheck(&mut self) -> Result<HistoryRecheck> {
        self.admitted().await.map_err(ReadError::into_error)?;
        let before = self.description.as_ref().ok_or_else(malformed)?;
        let mut current = description::read(&mut self.session, self.request.bounds, before.acquisition.clone()).await?;
        current.history.owner = recheck_owner(&mut self.session, &before.acquisition, &self.host, self.port).await?;
        // A setting that has changed meanwhile must still stop the capture.
        let capture = &mut current.history.settings.wait_capture;
        if self.waits_missing && *capture == before.history.settings.wait_capture {
            *capture = WaitCaptureState::Unavailable;
        }
        let observed_groups =
            if before.history.settings.layout.partitioned && before.history.replica_group_ids.is_empty() {
                self.runtime
                    .drained_groups()
                    .zip(self.waits.drained_groups())
                    .map(|(runtime, waits)| ObservedGroups { runtime: runtime.clone(), waits: waits.clone() })
            } else {
                None
            };
        Ok(HistoryRecheck { metadata: current.history, observed_groups })
    }
    pub async fn close(&mut self) -> SourceShutdown {
        self.retire_observation();
        self.session.close().await
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod database_acquisition_tests;

#[cfg(test)]
mod description_tests;

#[cfg(test)]
mod discovery_tests;

#[cfg(test)]
mod database_counters_tests;

#[cfg(test)]
mod settings_tests;

#[cfg(test)]
mod state_tests;

#[cfg(test)]
mod missing_waits_tests;
