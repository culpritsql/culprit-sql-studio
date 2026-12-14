//! Native log-rate projections have a common column roster.
use crate::row::{NativeRow, integer, invalid_data, optional_integer, optional_text};
use crate::{
    facts::{MssqlFact, snapshot::SnapshotSample},
    operations::current::points::CurrentPoint,
};
use culprit_model::{
    EngineId, Error, OwnerVisitor, OwnerWalkResult, Result, StateSourceCoverage, locate_error,
    plan::digest,
    time::{ObservationBounds, canonical_time},
};
use culprit_protocol::captured_snapshot::OperationalSource;
use culprit_protocol::{CollectionStop, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const COLUMNS: &str = "database_id AS configured_log_database_id,primary_group_id AS configured_log_group_id,primary_max_log_rate AS configured_log_workload_group,pool_max_log_rate AS configured_log_resource_pool,instance_max_log_rate AS configured_log_instance";
pub const CLOCK: &str = "CONVERT(varchar(40),SYSUTCDATETIME(),126)+'Z' AS configured_log_observed_at";
/// Only the requested system-view object and four fixed native columns are inspected. Hidden or changed
/// metadata cannot authorize a SQL projection which would erase otherwise readable query history.
pub const CAPABILITY: &str = "CASE WHEN (SELECT COUNT_BIG(*) FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.dm_user_db_resource_governance') AND ((name IN(N'primary_max_log_rate',N'pool_max_log_rate',N'instance_max_log_rate') AND system_type_id=TYPE_ID(N'bigint')) OR (name=N'primary_group_id' AND system_type_id=TYPE_ID(N'int'))))=4 THEN 1 ELSE 0 END";

pub fn capability(row: &NativeRow) -> Result<bool> {
    match integer(row, "configured_log_rate_capability")? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid_data()),
    }
}

pub fn declaration() -> &'static str {
    ",@culprit_log_database_id int=NULL,@culprit_log_group_id int=NULL,@culprit_log_workload_group bigint=NULL,@culprit_log_resource_pool bigint=NULL,@culprit_log_instance bigint=NULL"
}

pub fn assignment() -> &'static str {
    ",@culprit_log_database_id=MIN(native.configured_log_database_id),@culprit_log_group_id=MIN(native.configured_log_group_id),@culprit_log_workload_group=MIN(native.configured_log_workload_group),@culprit_log_resource_pool=MIN(native.configured_log_resource_pool),@culprit_log_instance=MIN(native.configured_log_instance)"
}

pub fn columns() -> &'static str {
    ",@culprit_log_database_id AS configured_log_database_id,@culprit_log_group_id AS configured_log_group_id,@culprit_log_workload_group AS configured_log_workload_group,@culprit_log_resource_pool AS configured_log_resource_pool,@culprit_log_instance AS configured_log_instance"
}

impl ConfiguredLogRateLimits {
    pub fn decode(row: &NativeRow, database_incarnation: &str, clock: &str) -> Result<Self> {
        let database_id = database_id(integer(row, "configured_log_database_id")?)?;
        let workload_group_id =
            optional_integer(row, "configured_log_group_id")?.map(narrow_id).transpose()?.map(|id| id.to_string());
        let counter = |column| -> Result<Option<String>> {
            optional_integer(row, column)?
                .map(|value| u64::try_from(value).map(|count| count.to_string()).map_err(|_| invalid_data()))
                .transpose()
        };
        let point = Self {
            observed_at: optional_text(row, clock)?.map(|at| canonical_time(&at)).transpose()?,
            database_id: database_id.to_string(),
            database_incarnation: database_incarnation.to_owned(),
            workload_group_id,
            workload_group_bytes_per_second: counter("configured_log_workload_group")?,
            resource_pool_bytes_per_second: counter("configured_log_resource_pool")?,
            instance_bytes_per_second: counter("configured_log_instance")?,
        };
        point.is_valid().then_some(point).ok_or_else(invalid_data)
    }
}

fn narrow_id(value: i64) -> Result<u32> {
    i32::try_from(value).ok().filter(|value| *value >= 0).map(|value| value as u32).ok_or_else(invalid_data)
}

fn database_id(value: i64) -> Result<u32> {
    narrow_id(value).and_then(|value| if value == 0 { Err(invalid_data()) } else { Ok(value) })
}

pub const CONFIGURED_LOG_RATES_SOURCE: &str = crate::read_sources::resources::CONFIGURED_LOG_RATES.id;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID, validate = Self::validate_admission)]
pub struct ConfiguredLogRateLimits {
    pub observed_at: Option<String>,
    pub database_id: String,
    /// Original logical database incarnation; an endpoint or a local numeric ID cannot replace it.
    pub database_incarnation: String,
    pub workload_group_id: Option<String>,
    pub workload_group_bytes_per_second: Option<String>,
    pub resource_pool_bytes_per_second: Option<String>,
    pub instance_bytes_per_second: Option<String>,
}

impl CurrentPoint for ConfiguredLogRateLimits {
    const SOURCE: &'static str = CONFIGURED_LOG_RATES_SOURCE;

    fn select<Request, Source, Row, Session>(fact: &MssqlFact<Request, Source, Row, Session>) -> Option<&Self> {
        let MssqlFact::ConfiguredLogRateLimits(point) = fact else { return None };
        Some(point)
    }

    fn accepts_coverage(context: Option<&NativeReadContext>, coverage: &StateSourceCoverage) -> bool {
        context.is_some_and(|context| context.partition.is_qualified() || !coverage.complete_scope)
    }

    fn matches_read(&self, context: Option<&NativeReadContext>, _coverage: &StateSourceCoverage) -> bool {
        context.is_some_and(|context| self.matches_context(context))
    }
}

impl ConfiguredLogRateLimits {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        self.observed_at.as_deref().is_none_or(|at| canonical_time(at).is_ok_and(|time| time == at))
            && native_integer(&self.database_id, i32::MAX as u64).is_some_and(|id| id > 0)
            && !self.database_incarnation.is_empty()
            && self.database_incarnation.len() <= 256
            && !self.database_incarnation.chars().any(char::is_control)
            && self.workload_group_id.as_deref().is_none_or(|id| native_integer(id, i32::MAX as u64).is_some())
            && [
                &self.workload_group_bytes_per_second,
                &self.resource_pool_bytes_per_second,
                &self.instance_bytes_per_second,
            ]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(|value| native_integer(value, i64::MAX as u64).is_some()))
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(locate_error!(invalid()));
        }
        serde_json::to_vec(&(&self.database_incarnation, &self.database_id, &self.observed_at))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }

    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.is_valid()
            && context.target.engine() == crate::ID
            && context
                .target
                .database()
                .is_some_and(|database| database.incarnation.as_deref() == Some(self.database_incarnation.as_str()))
            && self.observed_at.as_deref().is_none_or(|at| {
                ObservationBounds::new(&context.observed_from, &context.observed_until)
                    .is_some_and(|bounds| bounds.contains(at))
            })
    }
}

/// Exactly one current configuration point. Missing archived body retains the original source count.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID, validate = Self::validate_admission)]
pub struct ConfiguredLogRateRead {
    pub context: NativeReadContext,
    pub source: StateSourceCoverage,
    pub observation: Option<Box<ConfiguredLogRateLimits>>,
}

impl ConfiguredLogRateRead {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid_read(false))
    }

    pub fn from_rows<'row, Request: 'row, Source, Row, Session: 'row>(
        source: &Source,
        rows: impl IntoIterator<Item = &'row Row>,
        read_complete: bool,
    ) -> Result<Self>
    where
        Source: OperationalSource<Row> + 'row,
        Row: SnapshotSample<NativeFact = MssqlFact<Request, Source, Row, Session>> + 'row,
    {
        let (coverage, point) = ConfiguredLogRateLimits::recorded(source, rows)?;
        Self::from_original(source.operational_context()?, coverage, point, read_complete)
    }

    pub fn from_original(
        context: NativeReadContext,
        source: StateSourceCoverage,
        observation: Option<ConfiguredLogRateLimits>,
        read_complete: bool,
    ) -> Result<Self> {
        let read = Self { context, source, observation: observation.map(Box::new) };
        read.is_valid_read(read_complete).then_some(read).ok_or_else(|| locate_error!(invalid()))
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.context.is_valid()
            && self.context.target.engine() == crate::ID
            && self.context.target.database().is_some()
            && ConfiguredLogRateLimits::valid_population(
                Some(&self.context),
                &self.source,
                self.observation.as_deref(),
                read_complete,
            )
    }

    /// Share the recorded quantities only if the original and the masked namespace both agree with the point.
    pub fn redact_for_sharing(
        &mut self,
        redact_context: impl FnOnce(&mut NativeReadContext),
        redact_incarnation: impl FnOnce(&str) -> String,
    ) -> Result<()> {
        if !self.is_valid_read(false) {
            return Err(invalid());
        }
        redact_context(&mut self.context);
        if let Some(point) = &mut self.observation {
            point.database_incarnation = redact_incarnation(&point.database_incarnation);
        }
        self.is_valid_read(false).then_some(()).ok_or_else(invalid)
    }
}

fn native_integer(value: &str, maximum: u64) -> Option<u64> {
    value.parse::<u64>().ok().filter(|number| *number <= maximum && number.to_string() == value)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
