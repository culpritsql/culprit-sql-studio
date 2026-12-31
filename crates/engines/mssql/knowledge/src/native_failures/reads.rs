//! Non-flushing Extended Events acquisition for SQL Server `system_health` files and approved Azure SQL Database
//! `culprit_events` ring buffers. Never queries `sys.dm_xe_session_targets` on server sessions, never touches Azure's
//! internal `dl` session, and never starts or alters an Extended Events session.
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses};
use crate::database_identity::{self, GovernanceProjection, profile};
use crate::dataset::PlainSubject;
use crate::deadlock_history::reads::database as deadlock_session;
use crate::event_files::{
    self, Log, read_back_to, utc,
    walk::{self, BEHIND_THE_LAST_STEP, Limits, MOST_STEPS},
};
use crate::native_failures::extended_events::{
    ExtendedEventsFrame, MssqlExtendedEventObservation, MssqlExtendedEventsSnapshot, mark_deadlocks,
};
use crate::platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, INSTANCE_RESOURCE_EDITIONS};
use crate::query_store::reads::catalog_sql;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, ForeignRow, MaskedText, OnStandby, OwnRead, ReadId, ReadRow, Recipe, Repeats, Shared, Texts,
    WithoutRights,
};
use crate::rights;
use crate::row::{integer, invalid_data, optional_integer, optional_text, text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::{instance, sources};
use culprit_model::coverage::{SourcePart, UnreadLog, WhyPartial};
use culprit_model::error::SourceRefusal;
use culprit_model::plan::{DefinitionPayload, NativeLogLimits, PayloadUnavailable, digest};
use culprit_model::time::{ObservationBounds, canonical_time};
use culprit_model::{
    Error, ErrorCode, MeasurementScope, Result, SharedResourceKind, StateSourceCoverage, UtcInstant, parse_utc_instant,
    t,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, DatasetFields, DefinitionContentKind,
    RecipePurpose, SourcePartition, recipes::RecipeSubject,
};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
mod kept;
pub use kept::{KeptFailures, List};

/// The names of the events that are failures. Those of the same time are listed in this order.
const FAILURES: [&str; 3] = ["error_reported", "attention", "xml_deadlock_report"];

const MAX_CONFIGURED_PATH_BYTES: i64 = 8_000;
const MAX_FILE_SIZE_MB: i64 = 512;
const MAX_ROLLOVER_FILES: i64 = 64;
pub const MAX_EVENT_ROWS: usize = 128;
/// All failures of a server together, with their statements. The newest ones stay.
const MAX_KEPT_BYTES: usize = 1024 * 1024;
const MAX_EVENT_XML_BYTES: i64 = 256 * 1024;
/// The longest statement or deadlock graph that is kept with its failure.
const MAX_FIELD_BYTES: usize = 64 * 1024;
const MAX_DATABASE_MEMORY_KIB: i64 = 1_024;
const MAX_DATABASE_EVENTS: usize = 256;
const MAX_DATABASE_RING_BYTES: i64 = 4 * 1024 * 1024;
/// Which server it is and what its session writes, before the failures and after them, and the list of the files.
const QUERIES_BESIDE_THE_STEPS: u32 = 8;
const MAX_SOURCE_QUERIES: u32 = QUERIES_BESIDE_THE_STEPS + MOST_STEPS + BEHIND_THE_LAST_STEP;
const MAX_ALL_ANSWERS_BYTES: u32 = 8 * 1024 * 1024;
/// The text of 100 events with statements of 8 KB, or all that the session of a database keeps in its memory.
const MAX_ANSWER_BYTES: u32 = 3 * 1024 * 1024;
pub const DATABASE_SESSION: &str = "culprit_events";

/// The failures of a whole server, from the files of the event session that SQL Server always runs.
pub struct NativeFailures;
/// The failures of one Azure SQL database, from the event session that somebody made for Culprit.
pub struct DatabaseNativeFailures;

impl DeclaredRecipe for NativeFailures {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.native-failures"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: INSTANCE_RESOURCE_EDITIONS,
        rights: rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        // The highest number of SQL Server 2017 to 2025, at any size.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(398),
            log_writes: AtMost(2_778),
            memory_grants: AtMost(0),
            at_high_cpu: None,
            at_busy_disk: None,
        }),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::InstanceEpoch]),
            statements: |_, _| {
                let events = FAILURES.iter().flat_map(|name| [false, true].map(|part| walk::events_sql(name, part)));
                let files = [SYSTEM_HEALTH_CONFIGURATION.to_owned(), walk::files_sql(), walk::FIRST_EVENT.to_owned()];
                Ok(files.into_iter().chain(events).collect())
            },
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![fixture::recorded_files(), fixture::recorded_flood()]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "target": { "scope": "shared" } },
            { "event": "error-reported", "number": 1222, "severity": 16 },
        ])
    }
}

impl OwnRead for NativeFailures {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::NativeFailures);
    const SOURCES: &'static [&'static str] = &[sources::NATIVE_FAILURES.name];
    const READER: Reader = Reader::NativeFailures;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl DeclaredRecipe for DatabaseNativeFailures {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.database-native-failures"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureIdentity]),
            statements: |_, _| {
                let deadlocks = deadlock_session::CONFIGURATION;
                Ok(vec![
                    catalog_sql::edition(GovernanceProjection::Identity),
                    DATABASE_CONFIGURATION.to_owned(),
                    database_target_sql(),
                    deadlocks.to_owned(),
                ])
            },
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![fixture::recorded_ring(), fixture::recorded_ring_with_a_deadlock()]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "target": { "scope": "database" } },
            { "event": "error-reported", "number": 1222, "severity": 16 },
        ])
    }
}

impl OwnRead for DatabaseNativeFailures {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::NativeFailures);
    const SOURCES: &'static [&'static str] = &[sources::NATIVE_FAILURES.name];
    const READER: Reader = Reader::NativeFailures;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl ReadRow for ForeignRow<MssqlExtendedEventObservation> {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Sql,
        at: "statement",
        text: |event| Some(&event.statement),
        // It also takes the secrets out of what the client calls itself.
        mask: |event, _| event.redact(),
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;
    fn key(&self) -> Result<String> {
        self.0.key()
    }
    fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
}

// Persistent server catalog views do not read target_data and never force session-target flushing.
pub const SYSTEM_HEALTH_CONFIGURATION: &str = r#"SELECT TOP(2) /* culprit */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 c.event_session_id,c.max_dispatch_latency,target.target_id,target.package AS target_package,
 CONVERT(varchar(128),SQL_VARIANT_PROPERTY(f.value,'BaseType')) AS file_path_type,
 DATALENGTH(CONVERT(nvarchar(max),f.value)) AS file_path_bytes,
 CASE WHEN DATALENGTH(CONVERT(nvarchar(max),f.value))<=8000 THEN CONVERT(nvarchar(4000),f.value) END AS file_path,
 TRY_CONVERT(bigint,CONVERT(nvarchar(128),sz.value)) AS max_file_size_mb,
 TRY_CONVERT(bigint,CONVERT(nvarchar(128),ro.value)) AS max_rollover_files,
 CASE WHEN EXISTS(SELECT 1 FROM sys.server_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.package=N'sqlserver' AND e.name=N'error_reported') THEN 1 ELSE 0 END AS has_error_reported,
 CASE WHEN EXISTS(SELECT 1 FROM sys.server_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.package=N'sqlserver' AND e.name=N'attention') THEN 1 ELSE 0 END AS has_attention,
 CASE WHEN EXISTS(SELECT 1 FROM sys.server_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.package=N'sqlserver' AND e.name=N'xml_deadlock_report') THEN 1 ELSE 0 END AS has_deadlock_report,
 CASE WHEN EXISTS(SELECT 1 FROM sys.server_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.package=N'sqlserver'
   AND e.name IN (N'error_reported',N'attention',N'xml_deadlock_report') AND e.predicate IS NOT NULL) THEN 1 ELSE 0 END AS has_event_predicate
FROM sys.server_event_sessions c
JOIN sys.server_event_session_targets target ON target.event_session_id=c.event_session_id
JOIN sys.server_event_session_fields f ON f.event_session_id=c.event_session_id
 AND f.object_id=target.target_id AND f.name=N'filename'
LEFT JOIN sys.server_event_session_fields sz ON sz.event_session_id=c.event_session_id
 AND sz.object_id=target.target_id AND sz.name=N'max_file_size'
LEFT JOIN sys.server_event_session_fields ro ON ro.event_session_id=c.event_session_id
 AND ro.object_id=target.target_id AND ro.name=N'max_rollover_files'
WHERE c.name=N'system_health' AND target.name=N'event_file' AND target.package=N'package0'
OPTION(MAXDOP 1,LOOP JOIN)"#;

pub const DATABASE_CONFIGURATION: &str = r#"SELECT TOP (2) /* culprit */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 c.event_session_id,
 CONVERT(varchar(40),CAST(s.create_time AS datetime2(7)),126) AS generation,
 CONVERT(bigint,m.value) AS memory_kib,CONVERT(bigint,n.value) AS maximum_events,
 CASE WHEN EXISTS(SELECT 1 FROM sys.database_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.package=N'sqlserver' AND e.name=N'error_reported') THEN 1 ELSE 0 END AS has_error_reported,
 CASE WHEN EXISTS(SELECT 1 FROM sys.database_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.package=N'sqlserver' AND e.name=N'attention') THEN 1 ELSE 0 END AS has_attention,
 CASE WHEN EXISTS(SELECT 1 FROM sys.database_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.package=N'sqlserver' AND e.name=N'database_xml_deadlock_report') THEN 1 ELSE 0 END AS has_deadlock_report,
 CASE WHEN EXISTS(SELECT 1 FROM sys.database_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.package=N'sqlserver'
   AND e.name IN (N'error_reported',N'attention',N'database_xml_deadlock_report') AND e.predicate IS NOT NULL) THEN 1 ELSE 0 END AS has_event_predicate
FROM sys.database_event_sessions c
JOIN sys.dm_xe_database_sessions s ON s.name=c.name
JOIN sys.database_event_session_targets target ON target.event_session_id=c.event_session_id
JOIN sys.database_event_session_fields m ON m.event_session_id=c.event_session_id AND m.object_id=target.target_id AND m.name=N'max_memory'
JOIN sys.database_event_session_fields n ON n.event_session_id=c.event_session_id AND n.object_id=target.target_id AND n.name=N'max_events_limit'
WHERE c.name=@P1 AND target.name=N'ring_buffer' AND target.package=N'package0'
 AND (SELECT COUNT_BIG(*) FROM sys.database_event_session_targets x WHERE x.event_session_id=c.event_session_id)=1
OPTION(MAXDOP 1)"#;

/// What a list of failures may hold, and what its read may take.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    events: usize,
    /// The list stays in the memory of the collector, and so does that of each of its other servers.
    kept_bytes: usize,
    /// How often the read asks the files for events.
    steps: u32,
    answer_bytes: u32,
    all_answers_bytes: u32,
}

impl Room {
    pub fn of(budget: &CollectionBudget) -> Self {
        Self {
            events: MAX_EVENT_ROWS.min(budget.max_snapshot_rows as usize),
            kept_bytes: MAX_KEPT_BYTES,
            steps: MOST_STEPS.min(budget.max_queries.saturating_sub(MAX_SOURCE_QUERIES - MOST_STEPS)),
            answer_bytes: budget.page_bytes,
            all_answers_bytes: budget.total_bytes,
        }
    }

    pub(crate) fn limits(self) -> Limits {
        // One event more than there is room for shows that there are others.
        Limits::new(self.steps, self.events + 1, self.answer_bytes, self.all_answers_bytes)
            .with_largest(MAX_EVENT_XML_BYTES)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XelEventBatch {
    pub observations: Vec<MssqlExtendedEventObservation>,
    pub truncated: bool,
    pub why_partial: Option<WhyPartial>,
    pub unread: Option<UnreadLog>,
}

/// Why events can be missing where the log was read. Events that weren't understood are named first, because the setting of
/// the session is always the same.
fn why_partial(has_gap: bool, records_all: bool) -> Option<WhyPartial> {
    if has_gap { Some(WhyPartial::NotUnderstood) } else { (!records_all).then_some(WhyPartial::FilteredLog) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemHealthEventTarget {
    observed_at: String,
    configuration_fingerprint: String,
    log: Log,
    has_error_reported: bool,
    has_attention: bool,
    has_deadlock_report: bool,
    has_event_predicate: bool,
}

impl SystemHealthEventTarget {
    pub async fn read<R: SqlServerSession>(io: &mut R) -> Result<Self> {
        let rows = io.query(SYSTEM_HEALTH_CONFIGURATION, vec![], 2).await.map_err(source_error)?;
        let [row] = rows.as_slice() else { return Err(event_files::unavailable()) };
        let path_bytes = optional_integer(row, "file_path_bytes")?.ok_or_else(event_files::unavailable)?;
        if path_bytes < 0 {
            return Err(invalid_data());
        }
        if path_bytes > MAX_CONFIGURED_PATH_BYTES {
            return Err(CollectionStop::ByteLimit.error());
        }
        if let Some(max_file_size_mb) = optional_integer(row, "max_file_size_mb")?
            && !(1..=MAX_FILE_SIZE_MB).contains(&max_file_size_mb)
        {
            return Err(CollectionStop::ByteLimit.error());
        }
        if let Some(max_rollover_files) = optional_integer(row, "max_rollover_files")?
            && !(0..=MAX_ROLLOVER_FILES).contains(&max_rollover_files)
        {
            return Err(CollectionStop::ByteLimit.error());
        }
        let observed_at = canonical_time(&text(row, "observed_at")?)?;
        let session_id = integer(row, "event_session_id")?;
        let target_id = integer(row, "target_id")?;
        if session_id < 0 || target_id < 0 || text(row, "target_package")? != "package0" {
            return Err(invalid_data());
        }
        let path_type = optional_text(row, "file_path_type")?.ok_or_else(event_files::unavailable)?;
        if !matches!(path_type.as_str(), "char" | "varchar" | "nchar" | "nvarchar") {
            return Err(event_files::unavailable());
        }
        let path = optional_text(row, "file_path")?.ok_or_else(event_files::unavailable)?;
        let max_dispatch_latency = integer(row, "max_dispatch_latency")?;
        let log = Log::configured(&path, max_dispatch_latency)?;
        let has_error_reported = integer(row, "has_error_reported")? == 1;
        let has_attention = integer(row, "has_attention")? == 1;
        let has_deadlock_report = integer(row, "has_deadlock_report")? == 1;
        if !(has_error_reported || has_attention || has_deadlock_report) {
            return Err(event_files::unavailable());
        }
        let has_event_predicate = integer(row, "has_event_predicate")? == 1;
        let configuration_fingerprint = digest(
            &serde_json::to_vec(&(
                "system-health-native-failures-v2",
                session_id,
                target_id,
                "package0",
                &path,
                optional_integer(row, "max_file_size_mb")?,
                optional_integer(row, "max_rollover_files")?,
                max_dispatch_latency,
                has_error_reported,
                has_attention,
                has_deadlock_report,
                has_event_predicate,
            ))
            .map_err(|_| invalid_data())?,
        );
        Ok(Self {
            observed_at,
            configuration_fingerprint,
            log,
            has_error_reported,
            has_attention,
            has_deadlock_report,
            has_event_predicate,
        })
    }

    pub fn observed_at(&self) -> &str {
        &self.observed_at
    }

    pub fn confirmed_by(&self, current: &Self) -> bool {
        self.configuration_fingerprint == current.configuration_fingerprint
            && ObservationBounds::new(&self.observed_at, &current.observed_at).is_some()
    }

    pub fn capture_epoch(&self, instance: &instance::Context) -> Result<String> {
        serde_json::to_vec(&(instance.capture_epoch()?, &self.configuration_fingerprint))
            .map(|bytes| digest(&bytes))
            .map_err(|_| invalid_data())
    }

    fn covers_unfiltered_event_set(&self) -> bool {
        self.has_error_reported && self.has_attention && self.has_deadlock_report && !self.has_event_predicate
    }

    /// The newest failures of the server, on from those that are already kept.
    pub async fn failures<R: SqlServerSession>(
        &self,
        io: &mut R,
        room: Room,
        kept: &mut List,
    ) -> Result<XelEventBatch> {
        if room.events == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        let now = parse_utc_instant(&self.observed_at).map_err(|_| invalid_data())?;
        let unread = kept.read_on(io, &self.log, now, room).await;
        let unread = unread.map_err(|error| source_error(error.into()))?;
        let mut observations = kept.failures()?;
        // `mssql.system-health-deadlocks` reads the same files.
        mark_deadlocks(&mut observations, true, true);
        let has_row_gap = kept.has_unreadable();
        let truncated = unread.is_some();
        let why_partial = why_partial(has_row_gap, self.covers_unfiltered_event_set());
        Ok(XelEventBatch { observations, truncated, why_partial, unread })
    }
}

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_EVENT_ROWS as u32,
        max_snapshot_rows: MAX_EVENT_ROWS as u32,
        max_queries: MAX_SOURCE_QUERIES,
        max_pages: 16,
        page_bytes: MAX_ANSWER_BYTES,
        total_bytes: MAX_ALL_ANSWERS_BYTES,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..Default::default()
    })
}

enum VerifiedOwner {
    SystemHealth { instance: instance::Context, target: Box<SystemHealthEventTarget> },
    DatabaseSession { database: crate::database_identity::DatabaseAuthority, session_id: i64, generation: String },
}

/// A held authority is established only by the latest completed observation.
pub struct Capture {
    subject: CollectionSubject,
    room: Room,
    host: String,
    port: u16,
    kept_failures: KeptFailures,
    state: Option<VerifiedOwner>,
}

/// The failures that the server's own event session kept.
#[derive(Clone, Copy)]
pub struct NativeFailuresRequest;

impl FrozenRequest for NativeFailuresRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, kept_failures, .. }: Opening) -> Result<Capture> {
        subject.validate()?;
        match &subject {
            CollectionSubject::Database => {}
            CollectionSubject::Shared { resource }
                if resource.engine == crate::ID && resource.kind == SharedResourceKind::Instance => {}
            _ => return Err(unsupported()),
        }
        Ok(Capture { subject, room: Room::of(&budget), host, port, kept_failures, state: None })
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = ExtendedEventsFrame;

    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<ExtendedEventsFrame> {
        self.state = None;
        let mut frame = match &self.subject {
            CollectionSubject::Shared { .. } => {
                let (instance, at) = instance::read(io).await?;
                if !instance.supports_system_health() {
                    return Err(unsupported());
                }
                let target_resource = CollectionTarget::Shared(instance.identity.clone());
                if !self.subject.accepts(&target_resource) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let target = SystemHealthEventTarget::read(io).await?;
                if ObservationBounds::new(&at, target.observed_at()).is_none() {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let epoch = target.capture_epoch(&instance)?;
                let mut kept = self.kept_failures.of(&epoch);
                let batch = target.failures(io, self.room, &mut kept).await;
                self.kept_failures.keep(&epoch, kept);
                let batch = batch?;
                let frame = ExtendedEventsFrame {
                    partition: SourcePartition::InstanceLocal {
                        member: Some(instance.identity.clone()),
                        epoch: Some(epoch),
                    },
                    target: target_resource,
                    observed_from: at,
                    observed_until: target.observed_at().to_owned(),
                    why_partial: batch.why_partial,
                    unread: batch.unread,
                    observations: batch.observations,
                };
                self.state = Some(VerifiedOwner::SystemHealth { instance, target: Box::new(target) });
                frame
            }
            CollectionSubject::Database => {
                profile::ensure_offered(io, DatabaseNativeFailures::RECIPE.editions).await?;
                let database = database_identity::read_azure(io).await?;
                let captured = read_database_session(io, &database, &self.host, self.port, self.room).await?;
                self.state = Some(VerifiedOwner::DatabaseSession {
                    database,
                    session_id: captured.session_id,
                    generation: captured.generation,
                });
                captured.frame
            }
            CollectionSubject::ConfiguredConnection { .. } => return Err(invalid_data()),
        };
        frame.redact_statements(io.engine().grammar());
        Ok(frame)
    }

    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        match self.state.as_ref().ok_or_else(invalid_data)? {
            VerifiedOwner::SystemHealth { instance: original_instance, target: original_target } => {
                let current_target = SystemHealthEventTarget::read(io).await?;
                let (current_instance, at) = instance::read(io).await?;
                Ok(original_instance == &current_instance
                    && original_target.confirmed_by(&current_target)
                    && ObservationBounds::new(current_target.observed_at(), &at).is_some())
            }
            VerifiedOwner::DatabaseSession { database: original_db, session_id, generation } => {
                let current_db = database_identity::read_azure(io).await?;
                let rows = io
                    .query(DATABASE_CONFIGURATION, vec![SqlParameter::Text(DATABASE_SESSION.into())], 2)
                    .await
                    .map_err(source_error)?;
                let [row] = rows.as_slice() else { return Ok(false) };
                let current_generation = crate::sql_time::native_time(&text(row, "generation")?)?;
                Ok(original_db == &current_db
                    && integer(row, "event_session_id")? == *session_id
                    && &current_generation == generation)
            }
        }
    }
}
pub struct DatabaseCapture {
    pub frame: ExtendedEventsFrame,
    session_id: i64,
    generation: String,
}

pub async fn read_database_session<R: SqlServerSession>(
    io: &mut R,
    database: &crate::database_identity::DatabaseAuthority,
    host: &str,
    port: u16,
    room: Room,
) -> Result<DatabaseCapture> {
    if room.events == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let rows = io
        .query(DATABASE_CONFIGURATION, vec![SqlParameter::Text(DATABASE_SESSION.into())], 2)
        .await
        .map_err(source_error)?;
    let [config] = rows.as_slice() else { return Err(database_session_required()) };
    let observed_from = canonical_time(&text(config, "observed_at")?)?;
    let memory_kib = integer(config, "memory_kib")?;
    let maximum_events = integer(config, "maximum_events")?;
    if !(1..=MAX_DATABASE_MEMORY_KIB).contains(&memory_kib)
        || !(1..=MAX_DATABASE_EVENTS as i64).contains(&maximum_events)
    {
        return Err(database_session_required());
    }
    let has_error_reported = integer(config, "has_error_reported")? == 1;
    let has_attention = integer(config, "has_attention")? == 1;
    let has_deadlock_report = integer(config, "has_deadlock_report")? == 1;
    if !(has_error_reported || has_attention || has_deadlock_report) {
        return Err(database_session_required());
    }
    let has_event_predicate = integer(config, "has_event_predicate")? == 1;
    let session_id = integer(config, "event_session_id")?;
    let generation = crate::sql_time::native_time(&text(config, "generation")?)?;
    let target_sql = database_target_sql();
    let target_rows = io
        .query(
            &target_sql,
            vec![
                SqlParameter::Text(DATABASE_SESSION.into()),
                SqlParameter::Integer(session_id),
                SqlParameter::Text(generation.clone()),
                SqlParameter::Integer(MAX_DATABASE_RING_BYTES),
            ],
            2,
        )
        .await
        .map_err(source_error)?;
    let [target_row] = target_rows.as_slice() else { return Err(CollectionStop::SourceChanged.error()) };
    let observed_until = canonical_time(&text(target_row, "observed_until")?)?;
    if ObservationBounds::new(&observed_from, &observed_until).is_none() {
        return Err(CollectionStop::SourceChanged.error());
    }
    if integer(target_row, "target_bytes")? > MAX_DATABASE_RING_BYTES {
        return Err(CollectionStop::ByteLimit.error());
    }
    let xml = text(target_row, "target_xml")?;
    if xml.len() > MAX_DATABASE_RING_BYTES as usize {
        return Err(CollectionStop::ByteLimit.error());
    }
    let parsed = culprit_mssql_portable::plan::events::parse_xml(
        xml.as_bytes(),
        NativeLogLimits {
            input_bytes: MAX_DATABASE_RING_BYTES as usize,
            records: MAX_DATABASE_EVENTS,
            record_bytes: MAX_EVENT_XML_BYTES as usize,
            field_bytes: MAX_FIELD_BYTES,
        },
    )
    .map_err(|_| invalid_data())?;
    let mut observations = parsed.records;
    let shortened = parsed.issues.iter().filter_map(|issue| {
        let event = xml.split("<event ").nth(issue.position as usize + 1)?;
        without_long_fields(&format!("<event {event}"), None, issue.position)
    });
    let whole = observations.len();
    observations.extend(shortened);
    let has_every_event = observations.len() - whole == parsed.issues.len();
    let at = |event: &MssqlExtendedEventObservation| {
        Some(UtcInstant::parse(event.timestamp_utc.as_deref()?).ok()?.datetime())
    };
    observations.sort_by_cached_key(at);
    let kept = observations.split_off(observations.len().saturating_sub(room.events));
    let left_out = std::mem::replace(&mut observations, kept);
    let unread = left_out.last().and_then(|event| {
        let mut kept = observations.iter().filter_map(at);
        match at(event) {
            Some(left_out) => Some(read_back_to(kept, left_out)),
            None => kept.next(),
        }
    });
    let unread = unread.map(|time| UnreadLog::Before { time: utc(time) });
    for (position, row) in observations.iter_mut().enumerate() {
        row.position = crate::row::narrow::<u32>(position)?;
    }
    if observations.iter().any(|event| event.is_deadlock_graph() || event.is_deadlock_error()) {
        // The session `culprit_deadlocks` is optional too, and only one that Culprit can read has them.
        let history_has_them = matches!(deadlock_session::ConfiguredSession::probe(io).await, Ok(Some(_)));
        mark_deadlocks(&mut observations, history_has_them, has_deadlock_report && !has_event_predicate);
    }
    // Without the time of an event nobody can say how far the read went back.
    let has_gap = parsed.stopped.is_some() || !has_every_event || !left_out.is_empty() && unread.is_none();
    let records_all = has_error_reported && has_attention && has_deadlock_report && !has_event_predicate;
    let physical = database.physical_incarnation().ok_or_else(invalid_data)?;
    let epoch = digest(
        &serde_json::to_vec(&("mssql-database-events-epoch-v1", physical, DATABASE_SESSION, session_id, &generation))
            .map_err(|_| invalid_data())?,
    );
    Ok(DatabaseCapture {
        frame: ExtendedEventsFrame {
            partition: SourcePartition::InstanceLocal { member: None, epoch: Some(epoch) },
            target: CollectionTarget::Database(database.identity(host, port)),
            observed_from,
            observed_until,
            observations,
            why_partial: why_partial(has_gap, records_all),
            unread,
        },
        session_id,
        generation,
    })
}

pub async fn collect_staged<R: SqlServerSession>(
    io: &mut R,
    host: &str,
    port: u16,
) -> Result<(MssqlExtendedEventsSnapshot, StateSourceCoverage)> {
    let room = Room::of(&bounded_budget(&CollectionBudget::default()));
    // The edition comes with the server. A statement of its own would be one more than this source may send.
    let platform = instance::observe(io).await?;
    if platform.edition == ENGINE_EDITION_AZURE_SQL_DATABASE {
        let before = database_identity::read_azure(io).await?;
        let captured = read_database_session(io, &before, host, port, room).await?;
        let after = database_identity::read_azure(io).await?;
        if before != after {
            return Err(CollectionStop::SourceChanged.error());
        }
        let coverage = captured.frame.coverage();
        let snapshot = MssqlExtendedEventsSnapshot {
            source: sources::NATIVE_FAILURES.name.into(),
            observed_from: captured.frame.observed_from,
            observed_until: captured.frame.observed_until,
            resource: None,
            observations: captured.frame.observations,
        };
        if !snapshot.is_valid() {
            return Err(invalid_data());
        }
        return Ok((snapshot, coverage));
    }
    let before_instance = platform.context(io).await?.ok_or_else(unsupported)?;
    let observed_from = platform.observed_at;
    if !before_instance.supports_system_health() {
        return Err(unsupported());
    }
    let before_target = SystemHealthEventTarget::read(io).await?;
    let batch = before_target.failures(io, room, &mut List::default()).await?;
    let after_target = SystemHealthEventTarget::read(io).await?;
    let (after_instance, observed_until) = instance::read(io).await?;
    if before_instance != after_instance
        || !before_target.confirmed_by(&after_target)
        || ObservationBounds::new(&observed_from, &observed_until).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let snapshot = MssqlExtendedEventsSnapshot {
        source: sources::NATIVE_FAILURES.name.into(),
        observed_from,
        observed_until,
        resource: Some(before_instance.identity),
        observations: batch.observations,
    };
    if !snapshot.is_valid() {
        return Err(invalid_data());
    }
    let read = StateSourceCoverage::collected(sources::NATIVE_FAILURES.name.into(), snapshot.observations.len() as u32);
    let read = read.with_part(batch.why_partial.map(SourcePart::Because)).with_unread_log(batch.unread);
    Ok((snapshot, read))
}

/// An event of the files, or the beginning of one.
fn decode_single_event(xml: &str, at: Option<&str>, position: u32) -> Option<MssqlExtendedEventObservation> {
    decode_whole_event(xml, at, position).or_else(|| without_long_fields(xml, at, position))
}

/// A failure stays in the list even if its statement is too long. It still says what failed, when and in which session.
fn without_long_fields(xml: &str, at: Option<&str>, position: u32) -> Option<MssqlExtendedEventObservation> {
    // A deadlock of which nothing else is known. A report begins with its victims, and nearly each of them stands for one.
    const UNREAD_GRAPH: &str = "<deadlock><process-list><process/></process-list></deadlock>";
    let unread_report = |report: &str| {
        let victims =
            report.split_once("</victim-list>").map_or(1, |(list, _)| list.matches("<victimProcess ").count());
        format!(r#"<data name="xml_report"><value>{}</value></data>"#, UNREAD_GRAPH.repeat(victims.clamp(1, 1_024)))
    };
    let start = xml.find('>')? + 1;
    let (mut short, mut rest) = (xml[..start].to_owned(), &xml[start..]);
    while let Some(field) = rest.find('<').map(|start| &rest[start..]) {
        let ends = [("<data ", "</data>"), ("<action ", "</action>")];
        let Some((_, end)) = ends.into_iter().find(|(start, _)| field.starts_with(start)) else { break };
        let whole = field.find(end).map(|at| &field[..at + end.len()]);
        match whole.filter(|field| field.len() <= MAX_FIELD_BYTES) {
            Some(field) => short.push_str(field),
            None if field.starts_with(r#"<data name="xml_report""#) => short.push_str(&unread_report(field)),
            None => {}
        }
        let Some(whole) = whole else { break };
        rest = &field[whole.len()..];
    }
    short.push_str("</event>");
    let mut row = decode_whole_event(&short, at, position)?;
    if matches!(row.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }) {
        row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
    }
    Some(row)
}

fn decode_whole_event(
    xml: &str,
    fallback_timestamp_utc: Option<&str>,
    position: u32,
) -> Option<MssqlExtendedEventObservation> {
    let parsed = culprit_mssql_portable::plan::events::parse_xml(
        xml.as_bytes(),
        NativeLogLimits {
            input_bytes: MAX_EVENT_XML_BYTES as usize,
            records: 1,
            record_bytes: MAX_EVENT_XML_BYTES as usize,
            field_bytes: MAX_FIELD_BYTES,
        },
    )
    .ok()?;
    if !parsed.issues.is_empty() || parsed.stopped.is_some() || parsed.records.len() != 1 {
        return None;
    }
    let mut row = parsed.records.into_iter().next()?;
    row.position = position;
    if row.timestamp.is_none()
        && let Some(at) = fallback_timestamp_utc
    {
        row.timestamp = Some(at.to_owned());
        row.timestamp_utc = MssqlExtendedEventObservation::qualified_timestamp(at);
    }
    row.is_valid().then_some(row)
}

fn source_error(error: ReadError) -> Error {
    let error = error.into_error();
    if error.detail.is_none() {
        crate::sources::permission_hint(error, || culprit_model::message!("provider.mssql.native_failures.permissions"))
    } else {
        error
    }
}

/// Somebody has to create this session. Until then the collector names it once and goes on with its other reads.
fn database_session_required() -> Error {
    let off = SourceRefusal::switched_off("EVENT SESSION culprit_events");
    Error::new(ErrorCode::Unsupported, t!("provider.mssql.native_failures.session_required")).with_refusal(off)
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, t!("collection.unsupported"))
}

pub fn database_target_sql() -> String {
    let generation_matches = crate::sql_time::native_time_matches("s.create_time", "@P3");
    format!(
        r#"SELECT TOP (2) /* culprit */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_until,
 DATALENGTH(t.target_data) AS target_bytes,
 CASE WHEN DATALENGTH(t.target_data)<=@P4 THEN t.target_data END AS target_xml
FROM sys.dm_xe_database_sessions s
JOIN sys.dm_xe_database_session_targets t ON t.event_session_address=s.address
JOIN sys.database_event_sessions c ON c.name=s.name
WHERE s.name=@P1 AND c.event_session_id=@P2 AND {generation_matches}
 AND t.target_name=N'ring_buffer' OPTION(MAXDOP 1)"#
    )
}

#[cfg(test)]
mod tests;
