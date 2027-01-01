//! Nonflushing configured-file collection. Metadata witnesses describe the read owner at its boundaries,
//! never an older event's process/session generation or an uninterrupted retention horizon.
use super::continued::{self, DEADLOCK, Newest, Room};
use super::event_budget;
use super::native::{Covered, EventRead};
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses};
use crate::dataset::PlainSubject;
use crate::event_files::{
    self, LATE_BY_SECONDS, Log,
    walk::{self, BEHIND_THE_LAST_STEP, FIRST_EVENT, events_sql},
};
use crate::instance;
use crate::platform::INSTANCE_RESOURCE_EDITIONS;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{Cost, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, WithoutRights};
use crate::resources::instance::pressure::instance_pressure_sql;
use crate::rights;
use crate::row::{integer, invalid_data, optional_integer, optional_text, text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use chrono::{DateTime, Utc};
use culprit_model::coverage::sources::DEADLOCKS;
use culprit_model::plan::digest;
use culprit_model::time::canonical_time;
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// The deadlocks of a whole server, from the files of the event session that SQL Server always runs.
pub struct SystemHealthDeadlocks;

impl DeclaredRecipe for SystemHealthDeadlocks {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.system-health-deadlocks"),
        version: 6,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: INSTANCE_RESOURCE_EDITIONS,
        rights: rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(budget),
        // The highest number of SQL Server 2017 to 2025, at any size.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(530),
            log_writes: AtMost(1_762),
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
                Ok(vec![
                    CONFIGURATION.to_owned(),
                    instance_pressure_sql(),
                    walk::files_sql(),
                    FIRST_EVENT.to_owned(),
                    events_sql(DEADLOCK, false),
                    events_sql(DEADLOCK, true),
                ])
            },
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![fixture::recorded(), fixture::recorded_storm()]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "id": "process6007a5c28", "application": "billing", "wait_mode": "X" })
    }
}

impl OwnRead for SystemHealthDeadlocks {
    const SELECTS: Selects = Selects::DeadlockHistory { late_by_seconds: LATE_BY_SECONDS };
    const SOURCES: &'static [&'static str] = &[DEADLOCKS];
    const READER: Reader = Reader::Deadlocks;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

pub(super) fn budget(requested: &CollectionBudget) -> CollectionBudget {
    const EVENT_ROWS: u32 = 50;
    event_budget(requested, QUERIES_BESIDE_THE_STEPS + STEPS + BEHIND_THE_LAST_STEP, EVENT_ROWS)
}

/// A collector does this every minute, so it asks less often than the read of the failures. With more than 26 statements,
/// and one of them prepares the session, it would have to wait behind the other reads.
const STEPS: u32 = 12;

/// Who the server is and what its session writes, before and after the read, its load, its files and the first event.
const QUERIES_BESIDE_THE_STEPS: u32 = 9;

/// What a read with this budget has room for beside its other answers. Those have half of its bytes.
pub(crate) fn room(budget: &CollectionBudget) -> Room {
    Room {
        deadlocks: budget.max_snapshot_rows as usize,
        bytes: budget.total_bytes / 2,
        answer_bytes: budget.page_bytes,
        steps: budget.max_queries.saturating_sub(QUERIES_BESIDE_THE_STEPS + BEHIND_THE_LAST_STEP),
    }
}

const MAX_CONFIGURED_PATH_BYTES: i64 = 8_000;

// https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-xe-session-targets-transact-sql
// Persistent catalog configuration remains readable when the emitter is stopped. It does not read target_data.
// sys.dm_xe_session_targets would force target flushing; it is deliberately absent from this route.
pub const CONFIGURATION: &str = r#"SELECT TOP(2) /* culprit */
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 c.event_session_id,c.max_dispatch_latency,target.target_id,target.package AS target_package,
 CONVERT(varchar(128),SQL_VARIANT_PROPERTY(f.value,'BaseType')) AS file_path_type,
 DATALENGTH(CONVERT(nvarchar(max),f.value)) AS file_path_bytes,
 CASE WHEN DATALENGTH(CONVERT(nvarchar(max),f.value))<=8000 THEN CONVERT(nvarchar(4000),f.value) END AS file_path,
 TRY_CONVERT(bigint,sz.value) AS max_file_size_mb,
 TRY_CONVERT(bigint,rf.value) AS max_rollover_files
FROM sys.server_event_sessions c
JOIN sys.server_event_session_targets target ON target.event_session_id=c.event_session_id
JOIN sys.server_event_session_fields f ON f.event_session_id=c.event_session_id
 AND f.object_id=target.target_id AND f.name=N'filename'
LEFT JOIN sys.server_event_session_fields sz ON sz.event_session_id=c.event_session_id
 AND sz.object_id=target.target_id AND sz.name=N'max_file_size'
LEFT JOIN sys.server_event_session_fields rf ON rf.event_session_id=c.event_session_id
 AND rf.object_id=target.target_id AND rf.name=N'max_rollover_files'
WHERE c.name=N'system_health' AND target.name=N'event_file' AND target.package=N'package0'
 AND EXISTS(SELECT 1 FROM sys.server_event_session_events e
  WHERE e.event_session_id=c.event_session_id AND e.name=N'xml_deadlock_report' AND e.package=N'sqlserver')
OPTION(MAXDOP 1,LOOP JOIN)"#;

pub struct ConfiguredTarget {
    at: String,
    configuration_fingerprint: String,
    log: Log,
}

impl ConfiguredTarget {
    pub async fn read<R: SqlServerSession>(io: &mut R) -> Result<Self> {
        let rows = io.query(CONFIGURATION, vec![], 2).await.map_err(ReadError::into_error)?;
        let [row] = rows.as_slice() else { return Err(event_files::unavailable()) };
        let path_bytes = optional_integer(row, "file_path_bytes")?.ok_or_else(event_files::unavailable)?;
        if path_bytes < 0 {
            return Err(invalid_data());
        }
        if path_bytes > MAX_CONFIGURED_PATH_BYTES {
            return Err(culprit_protocol::CollectionStop::ByteLimit.error());
        }
        let at = canonical_time(&text(row, "observed_at")?)?;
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
        let max_file_size_mb = optional_integer(row, "max_file_size_mb")?;
        let max_rollover_files = optional_integer(row, "max_rollover_files")?;
        let configuration_fingerprint = digest(
            &serde_json::to_vec(&(
                "system-health-configured-file-v4",
                session_id,
                target_id,
                "package0",
                path,
                max_file_size_mb,
                max_rollover_files,
                max_dispatch_latency,
            ))
            .map_err(|_| invalid_data())?,
        );
        Ok(Self { at, configuration_fingerprint, log })
    }

    pub fn observed_at(&self) -> &str {
        &self.at
    }

    pub fn same_configuration(&self, other: &Self) -> bool {
        self.configuration_fingerprint == other.configuration_fingerprint
    }

    pub fn confirmed_by(&self, current: &Self) -> bool {
        self.same_configuration(current)
            && culprit_model::ObservationBounds::new(self.observed_at(), current.observed_at()).is_some()
    }

    pub fn capture_epoch(&self, instance: &instance::Context) -> Result<String> {
        serde_json::to_vec(&(instance.capture_epoch()?, &self.configuration_fingerprint))
            .map(|bytes| digest(&bytes))
            .map_err(|_| invalid_data())
    }

    /// The newest deadlocks of this window, for somebody who looks at them now.
    async fn newest<R: SqlServerSession>(
        &self,
        io: &mut R,
        window: (DateTime<Utc>, DateTime<Utc>),
        deadlocks: usize,
    ) -> EventRead<Newest> {
        continued::newest(io, &self.log, window, room_for_a_person(deadlocks)).await
    }

    /// The deadlocks since the last read. In a storm that's a part of them, and the newest come first.
    pub(super) async fn new_events<R: SqlServerSession>(
        &self,
        io: &mut R,
        epoch: &str,
        after: Option<&str>,
        window: (DateTime<Utc>, DateTime<Utc>),
        room: Room,
    ) -> Result<Covered> {
        continued::read(io, &continued::Request { log: &self.log, epoch, after, window, room }).await
    }
}

/// What the read for somebody who looks at the deadlocks now may bring.
pub(crate) fn room_for_a_person(deadlocks: usize) -> Room {
    const MIB: u32 = 1024 * 1024;
    Room { deadlocks, bytes: 10 * MIB, answer_bytes: 8 * MIB, steps: STEPS }
}

/// The newest deadlocks of the files that the session names, before the read and after it.
pub async fn newest<R: SqlServerSession>(
    io: &mut R,
    window: (DateTime<Utc>, DateTime<Utc>),
    deadlocks: usize,
) -> EventRead<Newest> {
    let original = ConfiguredTarget::read(io).await?;
    let newest = original.newest(io, window, deadlocks).await?;
    let current = ConfiguredTarget::read(io).await?;
    if !original.confirmed_by(&current) {
        return Err(culprit_protocol::CollectionStop::SourceChanged.error().into());
    }
    Ok(newest)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
