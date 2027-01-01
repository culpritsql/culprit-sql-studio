//! Native SQL Server Hyperscale log-rate acquisition, validation and interpretation.
mod declared;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub use declared::HyperscaleLogComponents;

use crate::facts::{MssqlFact, snapshot::FactIn};
use crate::reads::DeclaredRecipe as _;
use crate::rights::database_right;
use crate::row::{
    NativeRow, RowError, count, fits_bigint, integer, invalid_data, optional_count, optional_counter, optional_text,
    require_primary, text,
};
use culprit_check_kit::sections::{GenericDecl, SectionTitle, read_between};
use culprit_model::{
    Counter, DatabaseIdentity, EngineId, Error, ErrorCode, GenericSection, OwnerVisitor, OwnerWalkResult, Result,
    SectionBody, SectionCell, SectionEntry, SectionValue, SourceOutcome, SourceState, StateSourceCoverage,
    UnplacedAnswer, catalog_key,
    i18n::{Message, MessageValue},
    ids::valid_evidence_key,
    locate_error, message,
    plan::digest,
    t,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, own_rows::HostRow, saved_report::OwnRead};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub const SECTION: GenericDecl = GenericDecl {
    id: "hyperscale_log_components",
    source: HYPERSCALE_LOG_COMPONENTS_SOURCE,
    title: SectionTitle::new(catalog_key!("view.hyperscale_log_components.title")),
    invalid: catalog_key!("view.hyperscale_log_components.invalid"),
    fields: &[
        "source_rows",
        "configured_max_log_rate_bps",
        "component_id",
        "replica_id",
        "file_id",
        "role",
        "role_desc",
        "last_reported_time_without_offset",
        "current_max_log_rate_bps",
        "catchup_rate_bps",
        "catchup_distance_bytes",
    ],
};

const SOURCE_READ_QUERIES: u32 = 10;
const MAX_ENTRIES: usize = 256;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        max_snapshot_rows: MAX_HYPERSCALE_LOG_COMPONENT_ROWS,
        max_queries: SOURCE_READ_QUERIES,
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
pub const LAYOUT: &str = concat!(
    r#"SELECT /* culprit */
 CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,
 CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),'Edition')) AS database_edition,
 CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),'Updateability')) AS updateability,
 DB_ID() AS database_id,
 "#,
    database_right!("'VIEW DATABASE PERFORMANCE STATE'"),
    r#" AS performance_visibility,
 (SELECT COUNT_BIG(*) FROM sys.all_columns AS c
  WHERE c.object_id=OBJECT_ID(N'sys.dm_hs_database_log_rate') AND
   ((c.name=N'database_id' AND c.system_type_id=56 AND c.is_nullable=0)
    OR(c.name=N'replica_id' AND c.system_type_id=36 AND c.is_nullable=0)
    OR(c.name=N'file_id' AND c.system_type_id=56 AND c.is_nullable=1)
    OR(c.name IN(N'current_max_log_rate_bps',N'catchup_rate_bps',N'catchup_distance_bytes') AND c.system_type_id=127 AND c.is_nullable=0)
    OR(c.name=N'component_id' AND c.system_type_id=36 AND c.is_nullable=0)
    OR(c.name=N'role' AND c.system_type_id=48 AND c.is_nullable=0)
    OR(c.name=N'role_desc' AND c.system_type_id=231 AND c.max_length=120 AND c.is_nullable=1)
    OR(c.name=N'last_reported_time' AND c.system_type_id=61 AND c.is_nullable=1))) AS supported_columns,
 (SELECT COUNT_BIG(*) FROM sys.all_columns AS c
  WHERE c.object_id=OBJECT_ID(N'sys.dm_user_db_resource_governance')
   AND c.name=N'primary_max_log_rate' AND c.system_type_id=127) AS configured_rate_columns"#
);

/// The configured rate stands beside the components' limits, so that one statement shows whether a component allows less.
/// The capture reads its database's identity from the same governance view, so this column needs no other right.
pub fn components_sql(with_configured_rate: bool) -> String {
    let configured = if with_configured_rate {
        "(SELECT MAX(g.primary_max_log_rate) FROM sys.dm_user_db_resource_governance AS g WHERE g.database_id=DB_ID())"
    } else {
        "CAST(NULL AS bigint)"
    };
    format!(
        r#"SELECT TOP (@P1) /* culprit */ database_id,replica_id,file_id,
 current_max_log_rate_bps,component_id,role,role_desc,catchup_rate_bps,catchup_distance_bytes,
 CONVERT(varchar(23),last_reported_time,126) AS last_reported_time_without_offset,
 {configured} AS configured_max_log_rate_bps
 FROM sys.dm_hs_database_log_rate(DB_ID())
 WHERE database_id=DB_ID()
 ORDER BY component_id"#
    )
}

/// A server that hides whether anybody can write to its database doesn't get the question either.
fn require_writer(writable: Option<bool>) -> Result<()> {
    HyperscaleLogComponents::RECIPE.on_standby.admits(writable)?;
    require_primary(writable)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    database_id: u32,
    configured_rate: bool,
}

impl Layout {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        if integer(row, "edition")? != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            || optional_text(row, "database_edition")?.as_deref() != Some("Hyperscale")
        {
            return Err(Error::new(ErrorCode::Unsupported, t!("view.hyperscale_log_components.unavailable")));
        }
        // In another tier the primary has no such numbers either.
        require_writer(match optional_text(row, "updateability")?.as_deref() {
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
        let database_id = crate::row::code::<u32>(row, "database_id")?;
        if database_id == 0 || database_id > i32::MAX as u32 {
            return Err(invalid_data());
        }
        Ok(Self { database_id, configured_rate: integer(row, "configured_rate_columns")? == 1 })
    }

    pub fn statement(&self) -> String {
        components_sql(self.configured_rate)
    }

    pub fn database_id(&self) -> u32 {
        self.database_id
    }

    pub fn component(&self, row: &NativeRow, database: &DatabaseIdentity) -> Result<HyperscaleLogComponent, RowError> {
        let database_id = integer(row, "database_id")?;
        if database_id != i64::from(self.database_id) {
            return Err(invalid_data().into());
        }
        let point = HyperscaleLogComponent {
            database_id: database_id.to_string(),
            database_incarnation: database.incarnation.clone().ok_or_else(invalid_data)?,
            replica_id: optional_text(row, "replica_id")?,
            file_id: optional_counter(row, "file_id")?,
            component_id: text(row, "component_id")?,
            role: crate::row::code::<u8>(row, "role")?,
            role_desc: optional_text(row, "role_desc")?,
            current_max_log_rate_bps: count(row, "current_max_log_rate_bps")?,
            catchup_rate_bps: count(row, "catchup_rate_bps")?,
            catchup_distance_bytes: count(row, "catchup_distance_bytes")?,
            last_reported_time_without_offset: optional_text(row, "last_reported_time_without_offset")?,
            configured_max_log_rate_bps: optional_count(row, "configured_max_log_rate_bps")?,
        };
        point.fits_database(database).then_some(point).ok_or_else(|| invalid_data().into())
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
    pub current_max_log_rate_bps: Counter,
    pub catchup_rate_bps: Counter,
    pub catchup_distance_bytes: Counter,
    /// Native datetime has no offset. It is not compared with acquisition UTC or a wait incident.
    pub last_reported_time_without_offset: Option<String>,
    /// What the database may write at most, read by the same statement. It isn't a limit of this component.
    pub configured_max_log_rate_bps: Option<Counter>,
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
            && [
                Some(self.current_max_log_rate_bps),
                Some(self.catchup_rate_bps),
                Some(self.catchup_distance_bytes),
                self.configured_max_log_rate_bps,
            ]
            .into_iter()
            .all(fits_bigint)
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

pub(crate) fn explain_saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<GenericSection> {
    let points = read.rows.iter().map(|row| match row.own()? {
        MssqlFact::HyperscaleLogComponent(component) => Ok(ComponentPoint { key: row.sample.key, component }),
        _ => Err(locate_error!(invalid())),
    });
    explain(&ComponentRead::from_original(
        read.context.clone(),
        read.execution,
        read.only_source()?,
        points.collect::<Result<_>>()?,
        read.is_complete(),
    )?)
}

fn explain(read: &ComponentRead<'_>) -> Result<GenericSection> {
    let context = &read.context;
    let source = read.coverage;
    let missing = read.points.len() < source.records as usize || !read.read_complete;
    let readable = matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
    let partial = source.state == SourceState::Partial || readable && missing;
    let limited = read.points.len() > MAX_ENTRIES;
    let execution = read.execution;
    let owned = execution.unwrap_or(context).has_qualified_local_owner();
    let writable = execution.and_then(|context| context.database_writable).or(context.database_writable);
    let limitations = [
        Some(message!("view.hyperscale_log_components.scope")),
        Some(message!("view.hyperscale_log_components.limit.values")),
        Some(message!("view.hyperscale_log_components.limit.clock")),
        Some(message!("view.hyperscale_log_components.limit.cause")),
        Some(message!("view.hyperscale_log_components.limit.visibility")),
        Some(message!("view.hyperscale_log_components.verify")),
        (!owned).then(|| message!("view.hyperscale_log_components.limit.identity")),
        source.unplaced.as_ref().map(UnplacedAnswer::message),
        writable.is_none().then(|| message!("view.hyperscale_log_components.limit.role")),
        partial.then(|| message!("view.hyperscale_log_components.limit.partial")),
        limited.then(|| message!("view.hyperscale_log_components.limit.presentation")),
    ];
    let summary = if !readable {
        message!("view.hyperscale_log_components.summary.unavailable")
    } else if partial {
        message!("view.hyperscale_log_components.summary.partial")
    } else if read.points.is_empty() {
        message!("view.hyperscale_log_components.summary.empty")
    } else {
        message!(
            "view.hyperscale_log_components.summary.observed",
            count = MessageValue::Digits(read.points.len().to_string())
        )
    };
    let outcome = SourceOutcome {
        source: SECTION.source_id(),
        state: if partial { SourceState::Partial } else { source.state },
        reason: (source.state == SourceState::Unavailable)
            .then(|| message!("view.hyperscale_log_components.unavailable").into()),
    };
    let body = SectionBody {
        summary: Some(summary.into()),
        values: vec![
            SectionValue::new(
                "source_rows",
                message!("ui.replication.native_rows"),
                Counter::new(source.records.into()),
            ),
            SectionValue::new(
                "configured_max_log_rate_bps",
                message!("view.hyperscale_log_components.field.configured"),
                read.points.first().and_then(|point| point.component.configured_max_log_rate_bps).map(rate),
            ),
        ],
        entries: read.points.iter().take(MAX_ENTRIES).map(|point| entry(point.component)).collect(),
        ..Default::default()
    };
    let mut section = SECTION.section(
        context.section_origin()?,
        &outcome,
        Some(read.points.len() as u32),
        limitations.into_iter().flatten().map(Into::into).collect(),
        body,
    );
    let (from, until) = context.read_times()?;
    read_between(&mut section, from, until);
    Ok(section)
}

fn entry(point: &HyperscaleLogComponent) -> SectionEntry {
    let name = |value: &Option<String>| value.as_ref().map(SectionCell::name);
    SectionEntry {
        title: role(point.role).into(),
        explanation: message!("view.hyperscale_log_components.entry").into(),
        values: vec![
            SectionValue::new(
                "component_id",
                message!("view.hyperscale_log_components.field.component"),
                SectionCell::name(&point.component_id),
            ),
            SectionValue::new(
                "replica_id",
                message!("view.hyperscale_log_components.field.replica"),
                name(&point.replica_id),
            ),
            SectionValue::new("file_id", message!("view.hyperscale_log_components.field.file"), name(&point.file_id)),
            SectionValue::new(
                "role",
                message!("view.hyperscale_log_components.field.role"),
                SectionCell::Code { code: Counter::new(point.role.into()) },
            ),
            SectionValue::new(
                "role_desc",
                message!("view.hyperscale_log_components.field.role_desc"),
                name(&point.role_desc),
            ),
            SectionValue::new(
                "last_reported_time_without_offset",
                message!("view.hyperscale_log_components.field.clock"),
                point.last_reported_time_without_offset.clone().map(|at| SectionCell::LocalTime { at }),
            ),
            SectionValue::new(
                "current_max_log_rate_bps",
                message!("view.hyperscale_log_components.field.limit"),
                rate(point.current_max_log_rate_bps),
            ),
            SectionValue::new(
                "catchup_rate_bps",
                message!("view.hyperscale_log_components.field.rate"),
                rate(point.catchup_rate_bps),
            ),
            SectionValue::new(
                "catchup_distance_bytes",
                message!("view.hyperscale_log_components.field.distance"),
                message!(
                    "view.hyperscale_log_components.bytes",
                    value = MessageValue::Digits(point.catchup_distance_bytes.into())
                ),
            ),
        ],
        investigation: Vec::new(),
        verification: Vec::new(),
    }
}

pub(crate) fn rate(value: Counter) -> Message {
    message!("view.hyperscale_log_components.rate", value = MessageValue::Digits(value.into()))
}

pub(crate) fn role(role: u8) -> Message {
    match role {
        0 => message!("view.hyperscale_log_components.role.unknown"),
        1 => message!("view.hyperscale_log_components.role.storage"),
        2 => message!("view.hyperscale_log_components.role.primary"),
        4 => message!("view.hyperscale_log_components.role.replica"),
        5 => message!("view.hyperscale_log_components.role.local_destage"),
        6 => message!("view.hyperscale_log_components.role.destage"),
        10 => message!("view.hyperscale_log_components.role.geo_replica"),
        12 => message!("view.hyperscale_log_components.role.checkpoint"),
        14 => message!("view.hyperscale_log_components.role.migration"),
        _ => message!("view.hyperscale_log_components.role.unrecognized"),
    }
}

pub async fn read_layout(reader: &mut impl crate::session::SqlServerSession) -> Result<Layout> {
    let rows = reader.query(LAYOUT, vec![], 1).await.map_err(crate::session::ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Layout::decode(row)
}

#[cfg(test)]
mod layout_tests;
#[cfg(test)]
mod tests;
