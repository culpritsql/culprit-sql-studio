//! Native SQL Server Hyperscale log-rate acquisition, validation and interpretation.
use crate::row::{NativeRow, integer, invalid_data, optional_counter, optional_text, require_primary, text};
use culprit_model::{
    DatabaseIdentity, EngineId, Error, ErrorCode, Metric, OwnerVisitor, OwnerWalkResult, Result, SourceState,
    StateSourceCoverage, format, ids::valid_evidence_key, locate_error, plan::digest, t,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

const SOURCE_READ_QUERIES: u32 = 10;
const MAX_ENTRIES: usize = 256;

pub fn bounded_budget(caller: &CollectionBudget, session_setup_queries: u32) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        max_snapshot_rows: MAX_HYPERSCALE_LOG_COMPONENT_ROWS,
        max_queries: SOURCE_READ_QUERIES + session_setup_queries,
        page_rows: 64,
        max_pages: 32,
        page_bytes: 256 * 1024,
        total_bytes: 2 * 1024 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        ..CollectionBudget::default()
    })
}

// Exact schema observed on the authorized HS metadata-only check; the DMF was not executed or cost-qualified.
// No aliases/fallbacks are guessed from the conflicting documentation table.
pub const LAYOUT: &str = r#"SELECT /* culprit */
 CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,
 CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),'Edition')) AS database_edition,
 CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),'Updateability')) AS updateability,
 DB_ID() AS database_id,
 HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DATABASE PERFORMANCE STATE') AS performance_visibility,
 (SELECT COUNT_BIG(*) FROM sys.all_columns AS c
  WHERE c.object_id=OBJECT_ID(N'sys.dm_hs_database_log_rate') AND
   ((c.name=N'database_id' AND c.system_type_id=56 AND c.is_nullable=0)
    OR(c.name=N'replica_id' AND c.system_type_id=36 AND c.is_nullable=0)
    OR(c.name=N'file_id' AND c.system_type_id=56 AND c.is_nullable=1)
    OR(c.name IN(N'current_max_log_rate_bps',N'catchup_rate_bps',N'catchup_distance_bytes') AND c.system_type_id=127 AND c.is_nullable=0)
    OR(c.name=N'component_id' AND c.system_type_id=36 AND c.is_nullable=0)
    OR(c.name=N'role' AND c.system_type_id=48 AND c.is_nullable=0)
    OR(c.name=N'role_desc' AND c.system_type_id=231 AND c.max_length=120 AND c.is_nullable=1)
    OR(c.name=N'last_reported_time' AND c.system_type_id=61 AND c.is_nullable=1))) AS supported_columns"#;
pub const COMPONENTS: &str = r#"SELECT TOP (@P1) /* culprit */ database_id,replica_id,file_id,
 current_max_log_rate_bps,component_id,role,role_desc,catchup_rate_bps,catchup_distance_bytes,
 CONVERT(varchar(23),last_reported_time,126) AS last_reported_time_without_offset
 FROM sys.dm_hs_database_log_rate(DB_ID())
 WHERE database_id=DB_ID()
 ORDER BY component_id"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    database_id: u32,
}

impl Layout {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        if integer(row, "edition")? != 5 || optional_text(row, "database_edition")?.as_deref() != Some("Hyperscale") {
            return Err(Error::new(ErrorCode::Unsupported, t!("view.hyperscale_log_components.unavailable")));
        }
        require_primary(match optional_text(row, "updateability")?.as_deref() {
            Some("READ_WRITE") => Some(true),
            Some("READ_ONLY") => Some(false),
            _ => None,
        })?;
        if integer(row, "performance_visibility")? != 1 {
            return Err(Error::new(ErrorCode::PermissionDenied, t!("view.hyperscale_log_components.unavailable")));
        }
        if integer(row, "supported_columns")? != 10 {
            return Err(invalid_data());
        }
        let database_id = u32::try_from(integer(row, "database_id")?).map_err(|_| invalid_data())?;
        if database_id == 0 || database_id > i32::MAX as u32 {
            return Err(invalid_data());
        }
        Ok(Self { database_id })
    }

    pub fn database_id(&self) -> u32 {
        self.database_id
    }

    pub fn component(&self, row: &NativeRow, database: &DatabaseIdentity) -> Result<HyperscaleLogComponent> {
        let database_id = integer(row, "database_id")?;
        if database_id != i64::from(self.database_id) {
            return Err(invalid_data());
        }
        let point = HyperscaleLogComponent {
            database_id: database_id.to_string(),
            database_incarnation: database.incarnation.clone().ok_or_else(invalid_data)?,
            replica_id: optional_text(row, "replica_id")?,
            file_id: optional_counter(row, "file_id")?,
            component_id: text(row, "component_id")?,
            role: u8::try_from(integer(row, "role")?).map_err(|_| invalid_data())?,
            role_desc: optional_text(row, "role_desc")?,
            current_max_log_rate_bps: integer(row, "current_max_log_rate_bps")?.to_string(),
            catchup_rate_bps: integer(row, "catchup_rate_bps")?.to_string(),
            catchup_distance_bytes: integer(row, "catchup_distance_bytes")?.to_string(),
            last_reported_time_without_offset: optional_text(row, "last_reported_time_without_offset")?,
        };
        point.fits_database(database).then_some(point).ok_or_else(invalid_data)
    }
}

pub const HYPERSCALE_LOG_COMPONENTS_SOURCE: &str = crate::read_sources::resources::HYPERSCALE_LOG_COMPONENTS.id;
pub const MAX_HYPERSCALE_LOG_COMPONENT_ROWS: u32 = 1024;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID, validate = Self::validate_admission)]
pub struct HyperscaleLogComponent {
    pub database_id: String,
    pub database_incarnation: String,
    pub replica_id: Option<String>,
    pub file_id: Option<String>,
    pub component_id: String,
    /// Native tinyint; future/unknown roles stay numeric and never establish membership.
    pub role: u8,
    pub role_desc: Option<String>,
    pub current_max_log_rate_bps: String,
    pub catchup_rate_bps: String,
    pub catchup_distance_bytes: String,
    /// Native datetime has no offset. It is not compared with acquisition UTC or a wait incident.
    pub last_reported_time_without_offset: Option<String>,
}
impl HyperscaleLogComponent {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        bounded_integer(&self.database_id, i32::MAX as u64).is_some_and(|id| id > 0)
            && valid_evidence_key(&self.database_incarnation)
            && guid(&self.component_id)
            && self.replica_id.as_deref().is_none_or(guid)
            && self.file_id.as_deref().is_none_or(|id| bounded_integer(id, i32::MAX as u64).is_some_and(|id| id > 0))
            && self
                .role_desc
                .as_deref()
                .is_none_or(|name| name.encode_utf16().count() <= 60 && !name.chars().any(char::is_control))
            && [&self.current_max_log_rate_bps, &self.catchup_rate_bps, &self.catchup_distance_bytes]
                .into_iter()
                .all(|value| bounded_integer(value, i64::MAX as u64).is_some())
            && self
                .last_reported_time_without_offset
                .as_deref()
                .is_none_or(|at| crate::authority::native_datetime(at, "1753", 3))
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(locate_error!(invalid()));
        }
        serde_json::to_vec(&(&self.database_incarnation, &self.database_id, &self.component_id.to_ascii_lowercase()))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }
    pub fn fits_database(&self, database: &DatabaseIdentity) -> bool {
        self.is_valid()
            && database.engine == crate::ID
            && database.incarnation.as_deref() == Some(self.database_incarnation.as_str())
    }
}

fn bounded_integer(value: &str, maximum: u64) -> Option<u64> {
    value.parse::<u64>().ok().filter(|number| *number <= maximum && number.to_string() == value)
}
fn guid(value: &str) -> bool {
    value.len() == 36
        && value
            .bytes()
            .enumerate()
            .all(|(at, byte)| if [8, 13, 18, 23].contains(&at) { byte == b'-' } else { byte.is_ascii_hexdigit() })
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

pub fn invalid_read() -> Error {
    Error::invalid(t!("view.hyperscale_log_components.invalid"))
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct HyperscaleLogComponentEntry {
    pub observation_key: String,
    pub component_id: String,
    pub replica_id: Option<String>,
    pub file_id: Option<String>,
    pub current_max_log_rate_bps: String,
    pub catchup_rate_bps: String,
    pub catchup_distance_bytes: String,
    pub role: u8,
    pub role_desc: Option<String>,
    pub last_reported_time_without_offset: Option<String>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct HyperscaleLogComponentReport {
    pub context: NativeReadContext,
    pub native_source: StateSourceCoverage,
    pub source_state: SourceState,
    pub source_reason: Option<String>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<HyperscaleLogComponentEntry>,
}

pub struct ComponentPoint<'a> {
    pub key: &'a str,
    pub component: &'a HyperscaleLogComponent,
}

pub struct ComponentRead<'a> {
    context: NativeReadContext,
    execution: Option<&'a NativeReadContext>,
    coverage: &'a StateSourceCoverage,
    points: Vec<ComponentPoint<'a>>,
    read_complete: bool,
}

impl<'a> ComponentRead<'a> {
    pub fn from_original(
        context: NativeReadContext,
        execution: Option<&'a NativeReadContext>,
        coverage: &'a StateSourceCoverage,
        points: Vec<ComponentPoint<'a>>,
        read_complete: bool,
    ) -> Result<Self> {
        let database = context.target.database().ok_or_else(|| locate_error!(invalid()))?;
        let mut keys = BTreeSet::new();
        if !context.is_valid()
            || database.engine != crate::ID
            || !coverage.is_valid()
            || coverage.source != HYPERSCALE_LOG_COMPONENTS_SOURCE
            || coverage.records > MAX_HYPERSCALE_LOG_COMPONENT_ROWS
            || points.len() > coverage.records as usize
            || read_complete && points.len() != coverage.records as usize
            || !points.iter().all(|point| {
                matches!(coverage.state, SourceState::Collected | SourceState::Partial)
                    && keys.insert(point.key)
                    && point.component.fits_database(database)
                    && point.component.key().is_ok_and(|key| key == point.key)
            })
        {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { context, execution, coverage, points, read_complete })
    }
}

pub fn explain(read: &ComponentRead<'_>) -> Result<HyperscaleLogComponentReport> {
    let context = &read.context;
    let source = read.coverage;
    let missing = read.points.len() < source.records as usize || !read.read_complete;
    let readable = matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
    let partial = source.state == SourceState::Partial || readable && missing;
    let mut limitations = vec![
        t!("view.hyperscale_log_components.limit.values"),
        t!("view.hyperscale_log_components.limit.clock"),
        t!("view.hyperscale_log_components.limit.cause"),
        t!("view.hyperscale_log_components.limit.visibility"),
        t!("view.hyperscale_log_components.verify"),
    ];
    let execution = read.execution;
    if execution.map_or(!context.has_qualified_local_owner(), |context| !context.has_qualified_local_owner()) {
        limitations.push(t!("view.hyperscale_log_components.limit.identity"));
    }
    if execution.and_then(|context| context.database_writable).or(context.database_writable).is_none() {
        limitations.push(t!("view.hyperscale_log_components.limit.role"));
    }
    if partial {
        limitations.push(t!("view.hyperscale_log_components.limit.partial"));
    }
    let limited = read.points.len() > MAX_ENTRIES;
    if limited {
        limitations.push(t!("view.hyperscale_log_components.limit.presentation"));
    }
    let entries = read
        .points
        .iter()
        .take(MAX_ENTRIES)
        .map(|point| {
            let (key, point) = (point.key, point.component);
            HyperscaleLogComponentEntry {
                observation_key: key.to_owned(),
                component_id: point.component_id.clone(),
                replica_id: point.replica_id.clone(),
                file_id: point.file_id.clone(),
                current_max_log_rate_bps: point.current_max_log_rate_bps.clone(),
                catchup_rate_bps: point.catchup_rate_bps.clone(),
                catchup_distance_bytes: point.catchup_distance_bytes.clone(),
                role: point.role,
                role_desc: point.role_desc.clone(),
                last_reported_time_without_offset: point.last_reported_time_without_offset.clone(),
                title: role(point.role),
                explanation: t!("view.hyperscale_log_components.entry"),
                metrics: vec![
                    Metric::text(
                        t!("view.hyperscale_log_components.field.limit"),
                        rate(&point.current_max_log_rate_bps),
                    ),
                    Metric::text(t!("view.hyperscale_log_components.field.rate"), rate(&point.catchup_rate_bps)),
                    Metric::text(
                        t!("view.hyperscale_log_components.field.distance"),
                        t!(
                            "view.hyperscale_log_components.bytes",
                            value = format::digits(point.catchup_distance_bytes.clone())
                        ),
                    ),
                ],
            }
        })
        .collect::<Vec<_>>();
    Ok(HyperscaleLogComponentReport {
        context: context.clone(),
        native_source: source.clone(),
        source_state: if partial { SourceState::Partial } else { source.state },
        source_reason: (source.state == SourceState::Unavailable)
            .then(|| t!("view.hyperscale_log_components.unavailable")),
        read_complete: read.read_complete,
        native_rows: source.records,
        observed_rows: read.points.len() as u32,
        presented_rows: entries.len() as u32,
        entries_limited: limited,
        title: t!("view.hyperscale_log_components.title"),
        summary: if !readable {
            t!("view.hyperscale_log_components.summary.unavailable")
        } else if partial {
            t!("view.hyperscale_log_components.summary.partial")
        } else if entries.is_empty() {
            t!("view.hyperscale_log_components.summary.empty")
        } else {
            t!("view.hyperscale_log_components.summary.observed", count = format::digits(read.points.len().to_string()))
        },
        limitations,
        entries,
    })
}
fn rate(value: &str) -> String {
    t!("view.hyperscale_log_components.rate", value = format::digits(value.to_owned()))
}
fn role(role: u8) -> String {
    match role {
        0 => t!("view.hyperscale_log_components.role.unknown"),
        1 => t!("view.hyperscale_log_components.role.storage"),
        2 => t!("view.hyperscale_log_components.role.primary"),
        4 => t!("view.hyperscale_log_components.role.replica"),
        5 => t!("view.hyperscale_log_components.role.local_destage"),
        6 => t!("view.hyperscale_log_components.role.destage"),
        10 => t!("view.hyperscale_log_components.role.geo_replica"),
        12 => t!("view.hyperscale_log_components.role.checkpoint"),
        14 => t!("view.hyperscale_log_components.role.migration"),
        _ => t!("view.hyperscale_log_components.role.unrecognized"),
    }
}

pub async fn read_layout(reader: &mut impl crate::session::SqlServerSession) -> Result<Layout> {
    let rows = reader.query(LAYOUT, vec![], 1).await.map_err(crate::session::ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Layout::decode(row)
}
