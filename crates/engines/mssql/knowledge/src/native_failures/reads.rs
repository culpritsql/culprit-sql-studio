//! Non-flushing Extended Events acquisition for SQL Server `system_health` files and approved Azure SQL Database
//! `culprit_events` ring buffers. Never queries `sys.dm_xe_session_targets` on server sessions, never touches Azure's
//! internal `dl` session, and never starts or alters an Extended Events session.
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::deadlock_history::reads::database as deadlock_session;
use crate::event_files::{self, FILES, FilePlace, KeptPlace};
use crate::native_failures::extended_events::{
    ExtendedEventsFrame, MssqlExtendedEventObservation, MssqlExtendedEventsSnapshot, mark_deadlocks,
};
use crate::platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, INSTANCE_RESOURCE_EDITIONS};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, ForeignRow, MaskedText, OnStandby, OwnRead, ReadId, ReadRow, Recipe, Repeats, Shared, Texts,
    WithoutRights,
};
use crate::rights;
use crate::row::{NativeRow, integer, invalid_data, optional_integer, optional_text, text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::{database_identity, instance, sources};
use culprit_model::coverage::{SourcePart, UnreadLog, WhyPartial};
use culprit_model::plan::{DefinitionPayload, NativeLogLimits, PayloadUnavailable, digest};
use culprit_model::time::{ObservationBounds, canonical_time};
use culprit_model::{
    Error, ErrorCode, MeasurementScope, Result, SharedResourceKind, StateSourceCoverage, UtcInstant, t,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, DatasetFields, DefinitionContentKind,
    RecipePurpose, SourcePartition, recipes::RecipeSubject,
};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

const MAX_CONFIGURED_PATH_BYTES: i64 = 8_000;
const MAX_FILE_SIZE_MB: i64 = 512;
const MAX_ROLLOVER_FILES: i64 = 64;
pub const MAX_EVENT_ROWS: usize = 128;
const MAX_EVENT_XML_BYTES: i64 = 256 * 1024;
/// The longest statement or deadlock graph that is kept with its failure.
const MAX_FIELD_BYTES: usize = 64 * 1024;
const MAX_DATABASE_MEMORY_KIB: i64 = 1_024;
const MAX_DATABASE_EVENTS: usize = 256;
const MAX_DATABASE_RING_BYTES: i64 = 4 * 1024 * 1024;
const MAX_SOURCE_QUERIES: u32 = 8;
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
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: INSTANCE_RESOURCE_EDITIONS,
        rights: rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::InstanceEpoch]),
            statements: |_, _| {
                let events = system_health_events_sql();
                Ok(vec![SYSTEM_HEALTH_CONFIGURATION.to_owned(), newest_events_sql(), events])
            },
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![fixture::recorded_files()]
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
}

impl DeclaredRecipe for DatabaseNativeFailures {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.database-native-failures"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureIdentity]),
            statements: |_, _| {
                let deadlocks = deadlock_session::CONFIGURATION;
                Ok(vec![
                    PLATFORM_EDITION.to_owned(),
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
    const SCOPE: MeasurementScope = MeasurementScope::Server;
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
 c.event_session_id,target.target_id,target.package AS target_package,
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

/// SQL Server decodes every event of every file for a list of names, but only the matching ones for a single name: 41 ms
/// instead of 627 ms of CPU for 61 MB of files.
fn named_events(columns: &str, files: &str) -> String {
    ["error_reported", "attention", "xml_deadlock_report"]
        .map(|name| {
            format!("SELECT {columns} FROM sys.fn_xe_file_target_read_file({files}) WHERE object_name=N'{name}'")
        })
        .join("\n UNION ALL ")
}

/// Where the newest events begin that fit. It takes the newest file first, and goes back to older ones only while there is
/// room and time.
///
/// Few events of a kind are found at once. A flood of errors fills whole files, whose newest events come last, and nobody
/// knows a place near the end of a file. So the read goes through such a file in steps: the last event of a step says
/// which buffer it is in, and the next step begins after that buffer. On a busy server each call has to wait for its turn
/// on the processor, so many small steps take longer than all of their work. A step therefore grows until it takes a tenth
/// of a second. One that finds fewer events than it may has reached the end. Then the read takes the steps in turn, the
/// last one first, while there is room and time. `file_offset` names a buffer. Only a pattern, which has no offsets of a single file, is read at once.
///
/// It looks at the clock between its steps and starts none that would take too long, so it ends by itself within the
/// second that a statement has. It then says how far it got in a file whose end it didn't reach, and the next read goes on
/// there: from the file `@P4` after the buffer `@P5`. After a full answer that is the place where its oldest failure begins,
/// so the next answer has all the newest ones again, however large the file is by then. A file that begins after that place
/// is read as a whole, and the rest of the older one after it.
///
/// The keys of its table keep the events in both orders that it needs. So the server never sorts, and the read doesn't
/// wait for query memory.
pub fn newest_events_sql() -> String {
    let from = "@path,NULL,CASE WHEN @after IS NOT NULL THEN @path END,@after";
    let each_kind = [(1, "error_reported"), (2, "attention"), (3, "xml_deadlock_report")].map(|(kind, name)| {
        format!(
            "SELECT {kind} AS kind,file_offset,timestamp_utc FROM sys.fn_xe_file_target_read_file({from}) WHERE object_name=N'{name}'"
        )
    });
    let each_kind = each_kind.join("\n   UNION ALL ");
    format!(
        r"DECLARE /* culprit */ @started datetime2=SYSUTCDATETIME(),{FILES}
DECLARE @events TABLE(path nvarchar(260) NOT NULL,kind tinyint NOT NULL,file_offset bigint NOT NULL,timestamp_utc datetime2(7) NOT NULL,
 event int IDENTITY,PRIMARY KEY(path,kind,file_offset,event),UNIQUE(timestamp_utc,event));
DECLARE @parts TABLE(part int PRIMARY KEY,after bigint,took int NOT NULL);
DECLARE @path nvarchar(260)=(SELECT MAX(path) FROM @files),@first nvarchar(260),@from bigint,@is_part bit=0,@kind tinyint,@name nvarchar(60);
DECLARE @step bigint=CASE WHEN CHARINDEX(N'*',@path)=0 THEN 250 ELSE 9223372036854775807 END,@every bigint=9223372036854775807;
DECLARE @kept bigint,@found bigint,@part int,@parted int,@took int,@jump bigint,@next bigint,@after bigint,@until bigint,@asked datetime2;
DECLARE @oldest datetime2(7),@offset bigint,@since datetime2(7),@next_file nvarchar(260),@next_after bigint;
WHILE @path IS NOT NULL AND @is_part=0 AND (SELECT COUNT(*) FROM @events)<@P1
BEGIN
 SELECT @kind=1,@found=0,@kept=(SELECT @P5 FROM @files WHERE path=@path AND path=@P4 AND bytes>@P5);
 SET @after=@kept;
 WHILE @kind<=3 AND SYSUTCDATETIME()<DATEADD(ms,700,@started)
 BEGIN
  SELECT @name=CHOOSE(@kind,N'error_reported',N'attention',N'xml_deadlock_report'),@asked=SYSUTCDATETIME();
  INSERT @events SELECT TOP (@step) @path,@kind,file_offset,timestamp_utc
   FROM sys.fn_xe_file_target_read_file({from})
   WHERE object_name=@name OPTION(MAXDOP 1,OPTIMIZE FOR(@step=1));
  SET @found=@@ROWCOUNT;
  IF @found=@step BREAK;
  SET @kind+=1;
 END;
 IF @kind>3 SELECT @first=@path,@from=@kept;
 ELSE
 BEGIN
  SET @took=DATEDIFF(ms,@asked,SYSUTCDATETIME());
  SELECT @next=MAX(file_offset) FROM @events WHERE path=@path AND kind=@kind;
  DELETE @events WHERE path=@path;
  IF @found<@step
  BEGIN
   SELECT @next_file=@P4,@next_after=@P5;
   BREAK;
  END;
  DELETE @parts;
  INSERT @parts VALUES(1,@kept,@took);
  SELECT @parted=1,@jump=@step,@after=@next;
  WHILE @found=@jump AND SYSUTCDATETIME()<DATEADD(ms,500,@started)
  BEGIN
   SELECT @jump=1+CASE WHEN @took<=12 THEN 8*@jump ELSE 100*@jump/@took END,@asked=SYSUTCDATETIME();
   SELECT @next=MAX(file_offset),@found=COUNT_BIG(*) FROM (SELECT TOP (@jump) file_offset
    FROM sys.fn_xe_file_target_read_file({from})
    WHERE object_name=@name) listed OPTION(MAXDOP 1,OPTIMIZE FOR(@jump=1));
   IF @found>0
   BEGIN
    SELECT @parted+=1,@took=DATEDIFF(ms,@asked,SYSUTCDATETIME());
    INSERT @parts VALUES(@parted,@after,@took);
    SET @after=@next;
   END;
  END;
  SELECT @next_file=@path,@next_after=CASE WHEN @found<@jump AND @parted>1 THEN after ELSE @after END FROM @parts WHERE part=@parted;
  IF @found=@jump BREAK;
  SELECT @part=@parted,@until=@every;
  WHILE @part>0 AND (SELECT COUNT(*) FROM @events)<@P1 AND DATEADD(ms,3*(SELECT SUM(took) FROM @parts WHERE part>=@part),SYSUTCDATETIME())<DATEADD(ms,800,@started)
  BEGIN
   SELECT @after=after FROM @parts WHERE part=@part;
   INSERT @events SELECT TOP (@every) @path,kind,file_offset,timestamp_utc FROM (
   {each_kind}) listed WHERE file_offset+0<=@until OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
   SELECT @first=@path,@from=@after,@until=@after,@part-=1;
  END;
  IF @part=@parted BREAK;
 END;
 SELECT @is_part=CASE WHEN @from IS NOT NULL THEN 1 ELSE 0 END,@path=(SELECT MAX(path) FROM @files WHERE path<@first);
END;
SELECT @oldest=timestamp_utc FROM @events ORDER BY timestamp_utc DESC
 OFFSET @P1-1 ROWS FETCH NEXT 1 ROWS ONLY OPTION(MAXDOP 1);
IF @oldest IS NULL
BEGIN
 IF @is_part=1 SELECT @next_file=@first,@next_after=@from;
 IF @first IS NOT NULL AND (@is_part=1 OR @path IS NOT NULL)
 BEGIN
  SET @since=@started;
  SELECT TOP (1) @since=timestamp_utc
   FROM sys.fn_xe_file_target_read_file(@first,NULL,CASE WHEN @from IS NOT NULL THEN @first END,@from) OPTION(MAXDOP 1);
 END;
END;
ELSE
BEGIN
 SET @path=@first;
 SET @first=(SELECT MIN(path) FROM @events WHERE timestamp_utc>=@oldest);
 IF @path<>@first SET @from=NULL;
 SET @offset=(SELECT MIN(file_offset) FROM @events WHERE path=@first AND timestamp_utc>=@oldest);
 SET @from=ISNULL((SELECT MAX(file_offset) FROM @events WHERE path=@first AND file_offset<@offset AND CHARINDEX(N'*',@first)=0),@from);
 SELECT @next_file=@first,@next_after=@from;
END;
SELECT (SELECT COUNT(*) FROM @events) AS found,@first AS path,CONVERT(varchar(40),@oldest,126) AS oldest,@from AS buffer_before,
 CONVERT(varchar(40),@since,127)+'Z' AS read_since,CASE WHEN @oldest IS NULL AND @since IS NULL THEN @path END AS unread_file,
 (SELECT bytes FROM @files WHERE @oldest IS NULL AND @since IS NULL AND path=@path) AS unread_bytes,
 @next_file AS next_file,@next_after AS next_after;"
    )
}

/// The text of the newest events, of which [`newest_events_sql`] left few, as long as there is room for it. Many events
/// share one millisecond, so without an order the newest could be the ones that don't fit. A table with a key keeps them
/// in that order, because a sort waits for query memory: 1.6 MB here, and 35 MB of tempdb for all of 5,000 errors. SQL
/// Server finds nothing when it compares `timestamp_utc` itself, but compares the result of DATEADD.
///
/// The first event without room ends the list, because the older ones behind it would hide that it's missing. Of an event
/// that is too large it sends the beginning, which says what failed and when. The collation keeps that from ending within
/// a character, because the driver refuses a whole answer with half a character in it.
pub fn system_health_events_sql() -> String {
    let after =
        "f.path,NULL,CASE WHEN f.path=@P4 AND @P5>=0 THEN f.path END,CASE WHEN f.path=@P4 AND @P5>=0 THEN @P5 END";
    let events = named_events("file_name,file_offset,timestamp_utc,event_data", after);
    format!(
        r#"DECLARE /* culprit */ {FILES}
DECLARE @every bigint=9223372036854775807;
DECLARE @found TABLE(timestamp_utc datetime2(7) NOT NULL,event int IDENTITY,file_name nvarchar(260),file_offset bigint,
 event_xml nvarchar(max),PRIMARY KEY(timestamp_utc,event));
INSERT @found(timestamp_utc,file_name,file_offset,event_xml) SELECT TOP (@every)
 x.timestamp_utc,x.file_name,x.file_offset,
 CASE WHEN DATALENGTH(x.event_data)<=@P7 THEN x.event_data ELSE LEFT(x.event_data COLLATE Latin1_General_100_CI_AS_SC,8000) END AS event_xml
FROM @files f CROSS APPLY({events}) x
WHERE f.path>=@P4 AND (@P6=N'' OR DATEADD(nanosecond,0,x.timestamp_utc)>=CONVERT(datetime2(7),@P6))
OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
SELECT TOP (@P1) /* culprit */
 f.file_name,f.file_offset,CONVERT(varchar(40),f.timestamp_utc,127)+'Z' AS timestamp_utc,
 CASE WHEN SUM(ISNULL(DATALENGTH(f.event_xml),0)) OVER(ORDER BY f.timestamp_utc DESC,f.event DESC ROWS UNBOUNDED PRECEDING)<=@P8 THEN f.event_xml END AS event_xml
FROM @found f ORDER BY f.timestamp_utc DESC OPTION(MAXDOP 1)"#
    )
}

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

pub const PLATFORM_EDITION: &str = "SELECT /* culprit */ CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition";

/// What one answer with failures may hold.
#[derive(Clone, Copy)]
pub struct Room {
    events: usize,
    /// All texts together, as SQL Server counts them.
    text_bytes: i64,
}

impl Room {
    pub fn of(budget: &CollectionBudget) -> Self {
        let events = MAX_EVENT_ROWS.min(budget.max_snapshot_rows as usize);
        // One event more shows that there are older ones.
        Self { events, text_bytes: event_files::text_bytes(budget.page_bytes, events + 1).into() }
    }

    /// The largest event that ever fits.
    fn largest(self) -> i64 {
        self.text_bytes.min(MAX_EVENT_XML_BYTES)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XelEventBatch {
    pub observations: Vec<MssqlExtendedEventObservation>,
    pub truncated: bool,
    pub has_row_gap: bool,
    pub complete_scope: bool,
    pub is_filtered: bool,
    pub unread: Option<UnreadLog>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemHealthEventTarget {
    observed_at: String,
    configuration_fingerprint: String,
    pattern: String,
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
        let pattern = event_files::configured_pattern(&path)?;
        let has_error_reported = integer(row, "has_error_reported")? == 1;
        let has_attention = integer(row, "has_attention")? == 1;
        let has_deadlock_report = integer(row, "has_deadlock_report")? == 1;
        if !(has_error_reported || has_attention || has_deadlock_report) {
            return Err(event_files::unavailable());
        }
        let has_event_predicate = integer(row, "has_event_predicate")? == 1;
        let configuration_fingerprint = digest(
            &serde_json::to_vec(&(
                "system-health-native-failures-v1",
                session_id,
                target_id,
                "package0",
                &path,
                optional_integer(row, "max_file_size_mb")?,
                optional_integer(row, "max_rollover_files")?,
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
            pattern,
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

    /// The newest events with their text, and what of the files wasn't read. It goes on from `place`, and leaves there
    /// where the next read begins.
    async fn newest<R: SqlServerSession>(
        &self,
        io: &mut R,
        room: Room,
        place: &mut Option<FilePlace>,
    ) -> Result<(Vec<NativeRow>, Option<UnreadLog>)> {
        let most = room.events + 1;
        let (folder, name) = event_files::folder_and_name(&self.pattern);
        let mut parameters = vec![
            SqlParameter::Integer(most as i64),
            SqlParameter::Text(folder.to_owned()),
            SqlParameter::Text(name.to_owned()),
        ];
        let began = [
            SqlParameter::Text(place.as_ref().map(|place| place.file.clone()).unwrap_or_default()),
            SqlParameter::Integer(place.as_ref().map_or(-1, |place| place.after)),
        ];
        let began = parameters.iter().cloned().chain(began).collect();
        let rows = io.query(&newest_events_sql(), began, 1).await.map_err(source_error).inspect_err(|error| {
            // The next read can go on where this one ran out of time. Anything else can be wrong with the place itself.
            if CollectionStop::from_error(error) != CollectionStop::TimedOut {
                *place = None;
            }
        })?;
        let [border] = rows.as_slice() else { return Err(invalid_data()) };
        let next = optional_text(border, "next_file")?.zip(optional_integer(border, "next_after")?);
        *place = next.filter(|(_, after)| *after >= 0).map(|(file, after)| FilePlace { file, after });
        if let Some(file) = optional_text(border, "unread_file")? {
            // Without a list of the files only their pattern is known, and it has no size.
            let bytes = optional_integer(border, "unread_bytes")?.ok_or_else(|| CollectionStop::TimedOut.error())?;
            let bytes = u64::try_from(bytes).map_err(|_| invalid_data())?;
            return Ok((Vec::new(), Some(UnreadLog::NewestFile { file, bytes })));
        }
        let since = optional_text(border, "read_since")?.map(|time| canonical_time(&time)).transpose()?;
        let unread = since.map(|time| UnreadLog::Before { time });
        if integer(border, "found")? == 0 {
            return Ok((Vec::new(), unread));
        }
        parameters.extend([
            SqlParameter::Text(text(border, "path")?),
            SqlParameter::Integer(optional_integer(border, "buffer_before")?.unwrap_or(-1)),
            SqlParameter::Text(optional_text(border, "oldest")?.unwrap_or_default()),
            SqlParameter::Integer(room.largest()),
            SqlParameter::Integer(room.text_bytes),
        ]);
        let rows = io.query(&system_health_events_sql(), parameters, most).await.map_err(source_error)?;
        Ok((rows, unread))
    }

    /// The newest failures that fit, on from `place`.
    pub async fn failures<R: SqlServerSession>(
        &self,
        io: &mut R,
        room: Room,
        place: &mut Option<FilePlace>,
    ) -> Result<XelEventBatch> {
        if room.events == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        let (rows, mut unread) = self.newest(io, room, place).await?;
        let mut rows = rows
            .into_iter()
            .map(|row| {
                let (file_name, file_offset) = (text(&row, "file_name")?, integer(&row, "file_offset")?);
                if file_name.is_empty() || file_offset < 0 {
                    return Err(invalid_data());
                }
                let at = UtcInstant::parse(&text(&row, "timestamp_utc")?)?;
                Ok((at, (file_name, file_offset), optional_text(&row, "event_xml")?))
            })
            .collect::<Result<Vec<_>>>()?;
        // The server cuts its list by time, so the one too many is the oldest.
        rows.sort_by(|(left_at, left, _), (right_at, right, _)| (right_at, right).cmp(&(left_at, left)));
        let without_room = rows.iter().position(|(.., text)| text.is_none()).unwrap_or(rows.len());
        let left_out = !rows.split_off(without_room.min(room.events)).is_empty();
        rows.reverse();
        if left_out {
            // If not even the newest one is there, the list isn't empty but unknown.
            let (oldest, ..) = rows.first().ok_or_else(|| CollectionStop::ByteLimit.error())?;
            unread = Some(UnreadLog::Before { time: oldest.canonical() });
        }

        let mut observations = Vec::new();
        let mut has_row_gap = false;
        for (at, xml) in rows.iter().filter_map(|(at, _, xml)| Some((at, xml.as_ref()?))) {
            let position = crate::row::narrow::<u32>(observations.len())?;
            match decode_single_event(xml, Some(&at.canonical()), position) {
                Some(observation) => observations.push(observation),
                None => has_row_gap = true,
            }
        }
        // `mssql.system-health-deadlocks` reads the same files.
        mark_deadlocks(&mut observations, true, true);
        let truncated = unread.is_some();
        let is_filtered = !self.covers_unfiltered_event_set();
        let complete_scope = !truncated && !has_row_gap && !is_filtered;
        Ok(XelEventBatch { observations, truncated, has_row_gap, complete_scope, is_filtered, unread })
    }
}

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_EVENT_ROWS as u32,
        max_snapshot_rows: MAX_EVENT_ROWS as u32,
        max_queries: MAX_SOURCE_QUERIES,
        max_pages: 16,
        page_bytes: MAX_ANSWER_BYTES,
        total_bytes: 8 * 1024 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..Default::default()
    })
}

enum VerifiedOwner {
    SystemHealth { instance: instance::Context, target: SystemHealthEventTarget },
    DatabaseSession { database: crate::database_identity::DatabaseAuthority, session_id: i64, generation: String },
}

/// A held authority is established only by the latest completed observation.
pub struct Capture {
    subject: CollectionSubject,
    room: Room,
    host: String,
    port: u16,
    reached: KeptPlace,
    state: Option<VerifiedOwner>,
}

/// The failures that the server's own event session kept.
#[derive(Clone, Copy)]
pub struct NativeFailuresRequest;

impl FrozenRequest for NativeFailuresRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, reached, .. }: Opening) -> Result<Capture> {
        subject.validate()?;
        match &subject {
            CollectionSubject::Database => {}
            CollectionSubject::Shared { resource }
                if resource.engine == crate::ID && resource.kind == SharedResourceKind::Instance => {}
            _ => return Err(unsupported()),
        }
        Ok(Capture { subject, room: Room::of(&budget), host, port, reached, state: None })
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
                let mut place = self.reached.of(&epoch);
                let batch = target.failures(io, self.room, &mut place).await;
                self.reached.keep(&epoch, place);
                let batch = batch?;
                let frame = ExtendedEventsFrame {
                    partition: SourcePartition::InstanceLocal {
                        member: Some(instance.identity.clone()),
                        epoch: Some(epoch),
                    },
                    target: target_resource,
                    observed_from: at,
                    observed_until: target.observed_at().to_owned(),
                    complete_scope: batch.complete_scope,
                    is_filtered: batch.is_filtered,
                    unread: batch.unread,
                    observations: batch.observations,
                };
                self.state = Some(VerifiedOwner::SystemHealth { instance, target });
                frame
            }
            CollectionSubject::Database => {
                let edition = read_edition(io).await?;
                if edition != ENGINE_EDITION_AZURE_SQL_DATABASE {
                    return Err(Error::new(ErrorCode::Unsupported, t!("collection.azure_sql_only")));
                }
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
    observations.sort_by_cached_key(|event| event.timestamp_utc.as_deref().and_then(|at| UtcInstant::parse(at).ok()));
    let left_out = observations.len().saturating_sub(room.events);
    observations.drain(..left_out);
    let oldest = observations.first().and_then(|event| event.timestamp_utc.clone());
    let unread = oldest.filter(|_| left_out > 0).map(|time| UnreadLog::Before { time });
    for (position, row) in observations.iter_mut().enumerate() {
        row.position = crate::row::narrow::<u32>(position)?;
    }
    if observations.iter().any(|event| event.is_deadlock_graph() || event.is_deadlock_error()) {
        // The session `culprit_deadlocks` is optional too, and only one that Culprit can read has them.
        let history_has_them = matches!(deadlock_session::ConfiguredSession::probe(io).await, Ok(Some(_)));
        mark_deadlocks(&mut observations, history_has_them, has_deadlock_report && !has_event_predicate);
    }
    let is_filtered = !(has_error_reported && has_attention && has_deadlock_report) || has_event_predicate;
    let complete_scope = parsed.stopped.is_none() && has_every_event && left_out == 0 && !is_filtered;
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
            complete_scope,
            is_filtered,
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
    let batch = before_target.failures(io, room, &mut None).await?;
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
    let read = snapshot.observations.len() as u32;
    let coverage = StateSourceCoverage::observed(sources::NATIVE_FAILURES.name.into(), read, batch.complete_scope);
    let filtered = batch.is_filtered.then_some(SourcePart::Because(WhyPartial::FilteredLog));
    Ok((snapshot, coverage.with_unread_log(batch.unread).with_part(filtered)))
}

/// An event of the files, or the beginning of one.
fn decode_single_event(xml: &str, at: Option<&str>, position: u32) -> Option<MssqlExtendedEventObservation> {
    decode_whole_event(xml, at, position).or_else(|| without_long_fields(xml, at, position))
}

/// A failure stays in the list even if its statement is too long. It still says what failed, when and in which session.
fn without_long_fields(xml: &str, at: Option<&str>, position: u32) -> Option<MssqlExtendedEventObservation> {
    // One deadlock, of which nothing else is known.
    const UNREAD_GRAPH: &str =
        r#"<data name="xml_report"><value><deadlock><process-list><process/></process-list></deadlock></value></data>"#;
    let start = xml.find('>')? + 1;
    let (mut short, mut rest) = (xml[..start].to_owned(), &xml[start..]);
    while let Some(field) = rest.find('<').map(|start| &rest[start..]) {
        let ends = [("<data ", "</data>"), ("<action ", "</action>")];
        let Some((_, end)) = ends.into_iter().find(|(start, _)| field.starts_with(start)) else { break };
        let whole = field.find(end).map(|at| &field[..at + end.len()]);
        match whole.filter(|field| field.len() <= MAX_FIELD_BYTES) {
            Some(field) => short.push_str(field),
            None if field.starts_with(r#"<data name="xml_report""#) => short.push_str(UNREAD_GRAPH),
            None => {}
        }
        let Some(whole) = whole else { break };
        rest = &field[whole.len()..];
    }
    short.push_str("</event>");
    let mut row = decode_whole_event(&short, at, position)?;
    if matches!(row.statement, DefinitionPayload::Unavailable { .. }) {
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

async fn read_edition<R: SqlServerSession>(io: &mut R) -> Result<i64> {
    let rows = io.query(PLATFORM_EDITION, vec![], 1).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    integer(row, "edition")
}

fn source_error(error: ReadError) -> Error {
    let error = error.into_error();
    if error.detail.is_none() {
        crate::sources::permission_hint(error, || culprit_model::message!("provider.mssql.native_failures.permissions"))
    } else {
        error
    }
}

fn database_session_required() -> Error {
    Error::new(ErrorCode::Unsupported, t!("provider.mssql.native_failures.session_required"))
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
