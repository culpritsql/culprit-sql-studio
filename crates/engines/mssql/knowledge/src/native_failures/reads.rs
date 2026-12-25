//! Non-flushing Extended Events acquisition for SQL Server `system_health` files and approved Azure SQL Database
//! `culprit_events` ring buffers. Never queries `sys.dm_xe_session_targets` on server sessions, never touches Azure's
//! internal `dl` session, and never starts or alters an Extended Events session.
use crate::native_failures::extended_events::{
    ExtendedEventsFrame, MssqlExtendedEventObservation, MssqlExtendedEventsSnapshot,
};
use crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
use crate::row::{NativeRow, integer, invalid_data, optional_integer, optional_text, text};
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::{database_identity, instance, sources};
use culprit_model::coverage::UnreadLog;
use culprit_model::plan::{NativeLogLimits, digest};
use culprit_model::time::{ObservationBounds, canonical_time};
use culprit_model::{Error, ErrorCode, Result, SharedResourceKind, t};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, SourcePartition};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

const MIN_NATIVE_MAJOR: u32 = 14;
const MAX_CONFIGURED_PATH_BYTES: i64 = 8_000;
const MAX_FILE_SIZE_MB: i64 = 512;
const MAX_ROLLOVER_FILES: i64 = 64;
pub const MAX_EVENT_ROWS: usize = 128;
const MAX_EVENT_XML_BYTES: i64 = 256 * 1024;
const MAX_DATABASE_MEMORY_KIB: i64 = 1_024;
const MAX_DATABASE_EVENTS: usize = 256;
const MAX_DATABASE_RING_BYTES: i64 = 4 * 1024 * 1024;
const MAX_SOURCE_QUERIES: u32 = 8;
pub const DATABASE_SESSION: &str = "culprit_events";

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

/// The files of the session. SQL Server puts the time of its creation in the name of each file, so the names are in the
/// order of time. If a server doesn't list them, one pattern stands for all of them: the same events for more work.
const FILES: &str = r"@log nvarchar(260)=CONVERT(nvarchar(260),SERVERPROPERTY(N'ErrorLogFileName'));
DECLARE @folder nvarchar(260)=CASE WHEN @P2=N'' THEN LEFT(@log,LEN(@log)-PATINDEX(N'%[\/]%',REVERSE(@log))+1) ELSE @P2 END;
DECLARE @files TABLE(path nvarchar(260) PRIMARY KEY,bytes bigint);
BEGIN TRY INSERT @files EXEC sys.sp_executesql N'SELECT /* culprit */ full_filesystem_path,size_in_bytes FROM sys.dm_os_enumerate_filesystem(@folder,@name)',
 N'@folder nvarchar(260),@name nvarchar(260)',@folder,@P3; END TRY BEGIN CATCH END CATCH;
IF NOT EXISTS(SELECT * FROM @files) INSERT @files VALUES(@P2+@P3,NULL);";

/// Where the newest events begin that fit. It takes the newest file first, and goes back to older ones only while there is
/// room and time.
///
/// A flood of errors fills whole files, and reading them took longer than the second that the read has. So it reads in
/// steps and looks at the clock in between, and always ends by itself. Each step costs some time of its own, so a step
/// that took less than 100 ms makes the next one twice as large. A file that it can't finish counts as unread, because
/// its first events are its oldest ones. `file_offset` names a buffer of events: the last one can be cut, so the next step
/// reads it again. Only a pattern, which has no offsets of a single file, is read at once.
pub fn newest_events_sql() -> String {
    format!(
        r"DECLARE /* culprit */ @started datetime2=SYSUTCDATETIME(),{FILES}
DECLARE @events TABLE(path nvarchar(260),kind tinyint,file_offset bigint,timestamp_utc datetime2(7));
DECLARE @path nvarchar(260)=(SELECT MAX(path) FROM @files),@first nvarchar(260),@kind tinyint,@name nvarchar(60);
DECLARE @step bigint=CASE WHEN CHARINDEX(N'*',@path)=0 THEN 250 ELSE 9223372036854775807 END,@after bigint,@whole bigint,@began datetime2;
DECLARE @oldest datetime2(7),@offset bigint,@since datetime2(7);
WHILE @path IS NOT NULL AND (SELECT COUNT(*) FROM @events)<@P1
BEGIN
 SELECT @kind=1,@after=NULL;
 WHILE @kind<=3 AND SYSUTCDATETIME()<DATEADD(ms,700,@started)
 BEGIN
  SELECT @began=SYSUTCDATETIME(),@name=CHOOSE(@kind,N'error_reported',N'attention',N'xml_deadlock_report');
  INSERT @events SELECT TOP (@step) @path,@kind,file_offset,timestamp_utc
   FROM sys.fn_xe_file_target_read_file(@path,NULL,CASE WHEN @after IS NOT NULL THEN @path END,@after)
   WHERE object_name=@name OPTION(MAXDOP 1);
  IF @@ROWCOUNT<@step SELECT @kind+=1,@after=NULL;
  ELSE
  BEGIN
   DELETE @events WHERE path=@path AND kind=@kind
    AND file_offset=(SELECT MAX(file_offset) FROM @events WHERE path=@path AND kind=@kind);
   SET @whole=(SELECT MAX(file_offset) FROM @events WHERE path=@path AND kind=@kind);
   IF ISNULL(@whole,-1)=ISNULL(@after,-1) OR @began>DATEADD(ms,-100,SYSUTCDATETIME()) SET @step*=2;
   SET @after=@whole;
  END;
 END;
 IF @kind<=3 BREAK;
 SET @first=@path;
 SET @path=(SELECT MAX(path) FROM @files WHERE path<@first);
END;
DELETE @events WHERE path<@first OR @first IS NULL;
SELECT @oldest=timestamp_utc FROM @events ORDER BY timestamp_utc DESC
 OFFSET @P1-1 ROWS FETCH NEXT 1 ROWS ONLY OPTION(MAXDOP 1);
IF @oldest IS NULL SELECT TOP (1) @since=timestamp_utc
 FROM sys.fn_xe_file_target_read_file(@first,NULL,NULL,NULL) WHERE @path IS NOT NULL AND @first IS NOT NULL OPTION(MAXDOP 1);
ELSE SELECT TOP (1) @first=path,@offset=file_offset
 FROM @events WHERE timestamp_utc>=@oldest ORDER BY path,file_offset OPTION(MAXDOP 1);
SELECT (SELECT COUNT(*) FROM @events) AS found,@first AS path,CONVERT(varchar(40),@oldest,126) AS oldest,
 (SELECT MAX(file_offset) FROM @events WHERE path=@first AND file_offset<@offset AND CHARINDEX(N'*',@first)=0) AS buffer_before,
 CONVERT(varchar(40),@since,127)+'Z' AS read_since,CASE WHEN @oldest IS NULL AND @since IS NULL THEN @path END AS unread_file,
 (SELECT bytes FROM @files WHERE @oldest IS NULL AND @since IS NULL AND path=@path) AS unread_bytes;"
    )
}

/// The text of the newest events. Only what [`newest_events_sql`] left is sorted: sorting all of 5,000 errors with their
/// text took 35 MB of tempdb. Many events share one millisecond, so without the sort the newest could be the ones that
/// don't fit. SQL Server finds nothing when it compares `timestamp_utc` itself, but compares the result of DATEADD.
///
/// A read that goes on after a buffer keeps the order of the files instead, so that it can go on once more.
pub fn system_health_events_sql(has_watermark: bool) -> String {
    let (files, events) = if has_watermark {
        let events = "sys.fn_xe_file_target_read_file(@P3,NULL,@P4,@P5) x
WHERE x.object_name IN (N'error_reported',N'attention',N'xml_deadlock_report')";
        (String::new(), events.to_owned())
    } else {
        let after =
            "f.path,NULL,CASE WHEN f.path=@P4 AND @P5>=0 THEN f.path END,CASE WHEN f.path=@P4 AND @P5>=0 THEN @P5 END";
        let events = format!(
            "@files f CROSS APPLY({}) x
WHERE f.path>=@P4 AND (@P6=N'' OR DATEADD(nanosecond,0,x.timestamp_utc)>=CONVERT(datetime2(7),@P6))
ORDER BY x.timestamp_utc DESC",
            named_events("file_name,file_offset,timestamp_utc,event_data", after)
        );
        (format!("DECLARE /* culprit */ {FILES}\n"), events)
    };
    let largest = if has_watermark { "@P2" } else { "@P7" };
    format!(
        r#"{files}SELECT TOP (@P1) /* culprit */
 x.file_name,x.file_offset,
 CONVERT(varchar(40),CAST(x.timestamp_utc AS datetime2(7)),127)+'Z' AS timestamp_utc,
 DATALENGTH(x.event_data) AS event_bytes,CASE WHEN DATALENGTH(x.event_data)<={largest} THEN x.event_data END AS event_xml
FROM {events}
OPTION(MAXDOP 1)"#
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

/// Exact buffer-level checkpoint for `sys.fn_xe_file_target_read_file`. `file_offset` identifies a buffer that
/// can hold multiple events; `initial_offset` resumes after that entire buffer.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct XelBufferWatermark {
    pub file_name: String,
    pub file_offset: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XelEventBatch {
    pub observations: Vec<MssqlExtendedEventObservation>,
    pub completed_watermark: Option<XelBufferWatermark>,
    pub truncated: bool,
    pub partial_buffer: bool,
    pub has_row_gap: bool,
    pub complete_scope: bool,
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
        let [row] = rows.as_slice() else { return Err(configured_file_unavailable()) };
        let path_bytes = optional_integer(row, "file_path_bytes")?.ok_or_else(configured_file_unavailable)?;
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
        let path_type = optional_text(row, "file_path_type")?.ok_or_else(configured_file_unavailable)?;
        if !matches!(path_type.as_str(), "char" | "varchar" | "nchar" | "nvarchar") {
            return Err(configured_file_unavailable());
        }
        let path = optional_text(row, "file_path")?.ok_or_else(configured_file_unavailable)?;
        let pattern = configured_pattern(&path)?;
        let has_error_reported = integer(row, "has_error_reported")? == 1;
        let has_attention = integer(row, "has_attention")? == 1;
        let has_deadlock_report = integer(row, "has_deadlock_report")? == 1;
        if !(has_error_reported || has_attention || has_deadlock_report) {
            return Err(configured_file_unavailable());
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

    /// The newest events with their text, and what of the files wasn't read.
    async fn newest<R: SqlServerSession>(
        &self,
        io: &mut R,
        most: usize,
    ) -> Result<(Vec<NativeRow>, Option<UnreadLog>)> {
        let name = self.pattern.rfind(['/', '\\']).map_or(0, |separator| separator + 1);
        let (folder, name) = self.pattern.split_at(name);
        let mut parameters = vec![
            SqlParameter::Integer(most as i64),
            SqlParameter::Text(folder.to_owned()),
            SqlParameter::Text(name.to_owned()),
        ];
        let rows = io.query(&newest_events_sql(), parameters.clone(), 1).await.map_err(source_error)?;
        let [border] = rows.as_slice() else { return Err(invalid_data()) };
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
            SqlParameter::Integer(MAX_EVENT_XML_BYTES),
        ]);
        let rows = io.query(&system_health_events_sql(false), parameters, most).await.map_err(source_error)?;
        Ok((rows, unread))
    }

    pub async fn read_incremental<R: SqlServerSession>(
        &self,
        io: &mut R,
        watermark: Option<&XelBufferWatermark>,
        limit: usize,
    ) -> Result<XelEventBatch> {
        let limit = limit.min(MAX_EVENT_ROWS);
        if limit == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        if let Some(watermark) = watermark
            && (watermark.file_name.is_empty() || watermark.file_offset < 0)
        {
            return Err(invalid_data());
        }
        let (rows, mut unread) = match watermark {
            Some(watermark) => {
                let parameters = vec![
                    SqlParameter::Integer((limit + 1) as i64),
                    SqlParameter::Integer(MAX_EVENT_XML_BYTES),
                    SqlParameter::Text(self.pattern.clone()),
                    SqlParameter::Text(watermark.file_name.clone()),
                    SqlParameter::Integer(watermark.file_offset),
                ];
                let sql = system_health_events_sql(true);
                (io.query(&sql, parameters, limit + 1).await.map_err(source_error)?, None)
            }
            None => self.newest(io, limit + 1).await?,
        };
        let mut rows = rows
            .into_iter()
            .map(|row| {
                let (file_name, file_offset) = (text(&row, "file_name")?, integer(&row, "file_offset")?);
                if file_name.is_empty() || file_offset < 0 {
                    return Err(invalid_data());
                }
                let at = canonical_time(&text(&row, "timestamp_utc")?)?;
                Ok((XelBufferWatermark { file_name, file_offset }, at, row))
            })
            .collect::<Result<Vec<_>>>()?;
        // The newest events come first here, and the one too many is the oldest.
        if watermark.is_none() {
            rows.sort_by(|(left, left_at, _), (right, right_at, _)| (right, right_at).cmp(&(left, left_at)));
        }
        let left_out = rows.split_off(rows.len().min(limit)).into_iter().next().map(|(buffer, ..)| buffer);
        if watermark.is_none() {
            rows.reverse();
            if left_out.is_some() {
                unread = rows.first().map(|(_, time, _)| UnreadLog::Before { time: time.clone() });
            }
        }
        let truncated = left_out.is_some() || unread.is_some();
        let partial_buffer = rows.iter().any(|(buffer, ..)| Some(buffer) == left_out.as_ref());
        let completed_watermark = rows
            .iter()
            .rev()
            .map(|(buffer, ..)| buffer)
            .find(|buffer| Some(*buffer) != left_out.as_ref())
            .or(watermark)
            .cloned();

        let mut observations = Vec::new();
        let mut has_row_gap = false;
        for (_, row_timestamp_utc, row) in &rows {
            let event_bytes = optional_integer(row, "event_bytes")?.ok_or_else(invalid_data)?;
            if event_bytes < 0 {
                return Err(invalid_data());
            }
            if event_bytes > MAX_EVENT_XML_BYTES {
                has_row_gap = true;
                continue;
            }
            let Some(xml) = optional_text(row, "event_xml")? else {
                has_row_gap = true;
                continue;
            };
            let position = crate::row::narrow::<u32>(observations.len())?;
            match decode_single_event(&xml, Some(row_timestamp_utc), position) {
                Some(observation) => observations.push(observation),
                None => has_row_gap = true,
            }
        }
        let complete_scope =
            !truncated && !partial_buffer && !has_row_gap && watermark.is_none() && self.covers_unfiltered_event_set();
        Ok(XelEventBatch {
            observations,
            completed_watermark,
            truncated,
            partial_buffer,
            has_row_gap,
            complete_scope,
            unread,
        })
    }
}

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_EVENT_ROWS as u32,
        max_snapshot_rows: MAX_EVENT_ROWS as u32,
        max_queries: MAX_SOURCE_QUERIES,
        max_pages: 16,
        page_bytes: 1024 * 1024,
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
    limit: usize,
    host: String,
    port: u16,
    state: Option<VerifiedOwner>,
}

/// The failures that the server's own event session kept.
#[derive(Clone, Copy)]
pub struct NativeFailuresRequest;

impl FrozenRequest for NativeFailuresRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, .. }: Opening) -> Result<Capture> {
        subject.validate()?;
        match &subject {
            CollectionSubject::Database => {}
            CollectionSubject::Shared { resource }
                if resource.engine == crate::ID && resource.kind == SharedResourceKind::Instance => {}
            _ => return Err(unsupported()),
        }
        let limit = MAX_EVENT_ROWS.min(budget.max_snapshot_rows as usize);
        Ok(Capture { subject, limit, host, port, state: None })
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
                if instance.major < MIN_NATIVE_MAJOR {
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
                let batch = target.read_incremental(io, None, self.limit).await?;
                let epoch = target.capture_epoch(&instance)?;
                let frame = ExtendedEventsFrame {
                    partition: SourcePartition::InstanceLocal {
                        member: Some(instance.identity.clone()),
                        epoch: Some(epoch),
                    },
                    target: target_resource,
                    observed_from: at,
                    observed_until: target.observed_at().to_owned(),
                    complete_scope: batch.complete_scope,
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
                let captured = read_database_session(io, &database, &self.host, self.port, self.limit).await?;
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
    limit: usize,
) -> Result<DatabaseCapture> {
    let limit = limit.min(MAX_EVENT_ROWS);
    if limit == 0 {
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
            records: limit,
            record_bytes: MAX_EVENT_XML_BYTES as usize,
            field_bytes: 64 * 1024,
        },
    )
    .map_err(|_| invalid_data())?;
    let mut observations = parsed.records;
    for (position, row) in observations.iter_mut().enumerate() {
        row.position = crate::row::narrow::<u32>(position)?;
    }
    let complete_scope = parsed.stopped.is_none()
        && parsed.issues.is_empty()
        && has_error_reported
        && has_attention
        && has_deadlock_report
        && !has_event_predicate;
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
            unread: None,
        },
        session_id,
        generation,
    })
}

pub async fn collect_staged<R: SqlServerSession>(
    io: &mut R,
    host: &str,
    port: u16,
) -> Result<(MssqlExtendedEventsSnapshot, bool, Option<UnreadLog>)> {
    // The edition comes with the server. A statement of its own would be one more than this source may send.
    let platform = instance::observe(io).await?;
    if platform.edition == ENGINE_EDITION_AZURE_SQL_DATABASE {
        let before = database_identity::read_azure(io).await?;
        let captured = read_database_session(io, &before, host, port, MAX_EVENT_ROWS).await?;
        let after = database_identity::read_azure(io).await?;
        if before != after {
            return Err(CollectionStop::SourceChanged.error());
        }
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
        return Ok((snapshot, captured.frame.complete_scope, None));
    }
    let before_instance = platform.context(io).await?.ok_or_else(unsupported)?;
    let observed_from = platform.observed_at;
    if before_instance.major < MIN_NATIVE_MAJOR {
        return Err(unsupported());
    }
    let before_target = SystemHealthEventTarget::read(io).await?;
    let batch = before_target.read_incremental(io, None, MAX_EVENT_ROWS).await?;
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
    Ok((snapshot, batch.complete_scope, batch.unread))
}

fn decode_single_event(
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
            field_bytes: 64 * 1024,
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

fn configured_pattern(path: &str) -> Result<String> {
    let windows_drive = path.as_bytes().get(0..3).is_some_and(|prefix| {
        prefix[0].is_ascii_alphabetic() && prefix[1] == b':' && matches!(prefix[2], b'\\' | b'/')
    });
    let unix_absolute = path.starts_with('/');
    let unc_absolute = path.strip_prefix(r"\\").is_some_and(|tail| {
        let mut parts = tail.split('\\');
        parts.next().is_some_and(|server| !server.is_empty())
            && parts.next().is_some_and(|share| !share.is_empty())
            && parts.next().is_some_and(|file| !file.is_empty())
    });
    // A new server has only the name here. SQL Server itself looks for it in its own log folder.
    let bare_name = !path.contains(['/', '\\', ':']);
    if !(windows_drive || unix_absolute || unc_absolute || bare_name)
        || path.chars().any(char::is_control)
        || path.contains(['*', '?', '#'])
    {
        return Err(configured_file_unavailable());
    }
    let (stem, extension) = path.rsplit_once('.').ok_or_else(configured_file_unavailable)?;
    if !extension.eq_ignore_ascii_case("xel") || stem.is_empty() || stem.ends_with(['/', '\\']) {
        return Err(configured_file_unavailable());
    }
    Ok(format!("{stem}_*.{extension}"))
}

fn source_error(error: ReadError) -> Error {
    let error = error.into_error();
    if error.detail.is_none() {
        crate::sources::permission_hint(error, || culprit_model::message!("provider.mssql.native_failures.permissions"))
    } else {
        error
    }
}

fn configured_file_unavailable() -> Error {
    Error::new(ErrorCode::Unsupported, t!("provider.mssql.deadlocks.configured_file_unavailable"))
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
