//! The owner describes what can be read. The driver binds values and establishes the member,
//! source layout, coverage, clocks, transaction and settlement before publication.

use std::time::Duration;

use culprit_model::{
    DatabaseIdentity, EngineOwners, Error, ErrorCode, Result, SharedResourceIdentity, SharedResourceKind, SourceId, t,
    version_at_least,
};
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionTarget, EngineTypes, ObservationFrame, SourcePartition,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{ID, activity, catalog, invalid, jobs, label, operations, workload};

pub mod sources;

pub const GROUP_REPLICATION_SOURCE: &str = "mysql-group-replication";
pub const GALERA_SOURCE: &str = "mariadb-galera";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum Flavor {
    Mysql,
    Mariadb,
}

impl Flavor {
    /// From `VERSION()`: MariaDB says so (`11.8.9-MariaDB-ubu2404`, `10.11.6-MariaDB-log`).
    pub fn of_version(version: &str) -> Flavor {
        if version.to_ascii_lowercase().contains("mariadb") { Flavor::Mariadb } else { Flavor::Mysql }
    }

    pub fn name(self) -> &'static str {
        match self {
            Flavor::Mysql => "MySQL",
            Flavor::Mariadb => "MariaDB",
        }
    }

    pub fn timeout_for(self, timeout: Duration) -> String {
        match self {
            Flavor::Mysql => format!("SET SESSION max_execution_time = {}", timeout.as_millis().max(1)),
            Flavor::Mariadb => format!("SET SESSION max_statement_time = {}", timeout.as_secs_f64().max(0.001)),
        }
    }

    /// Lifts the timeout for a statement the person chose to run as a change: MySQL never limited it.
    pub fn no_timeout(self) -> Option<&'static str> {
        match self {
            Flavor::Mysql => None,
            Flavor::Mariadb => Some("SET SESSION max_statement_time = 0"),
        }
    }

    pub fn version_at_least(self, version: &str, minimum: [u32; 3]) -> bool {
        version_at_least(
            if self == Self::Mariadb { version.strip_prefix("5.5.5-").unwrap_or(version) } else { version },
            minimum,
        )
    }
}

pub fn has_mariadb_uid(version: &str) -> bool {
    let version = version.strip_prefix("5.5.5-").unwrap_or(version);
    const BACKPORTS: [[u32; 3]; 7] =
        [[10, 5, 26], [10, 6, 19], [10, 11, 9], [11, 1, 6], [11, 2, 5], [11, 4, 3], [11, 5, 2]];
    culprit_model::version_at_least(version, [11, 6, 1])
        || BACKPORTS.iter().any(|minimum| {
            culprit_model::version_at_least(version, *minimum)
                && !culprit_model::version_at_least(version, [minimum[0], minimum[1] + 1, 0])
        })
}

pub fn member_expression(flavor: Flavor, version: &str) -> &'static str {
    match flavor {
        Flavor::Mysql => "@@GLOBAL.server_uuid",
        Flavor::Mariadb if has_mariadb_uid(version) => "@@GLOBAL.server_uid",
        Flavor::Mariadb => "NULL",
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ServerFeatures<'a> {
    pub flavor: Flavor,
    pub version: &'a str,
    pub performance_schema: bool,
    pub slow_log_table: bool,
    pub quantile_columns: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability {
    Available,
    Unsupported,
}

#[derive(Clone, Copy, Debug)]
pub enum AvailabilityRule {
    Native,
    Instrumented,
    SlowLog,
    SummaryQuantiles,
    StatementHistogram,
    ColumnHistogram,
    GroupReplication,
    Galera,
    Jobs,
}
impl AvailabilityRule {
    pub fn available(self, features: ServerFeatures<'_>) -> Availability {
        use AvailabilityRule::*;
        let mysql = features.flavor == Flavor::Mysql;
        let supports = match self {
            Native => true,
            Instrumented => features.performance_schema,
            SlowLog => features.slow_log_table,
            SummaryQuantiles => features.performance_schema && features.quantile_columns,
            StatementHistogram => {
                mysql && features.performance_schema && version_at_least(features.version, [8, 0, 19])
            }
            ColumnHistogram => !mysql || version_at_least(features.version, [8, 0, 0]),
            GroupReplication => mysql && features.performance_schema && version_at_least(features.version, [5, 7, 17]),
            Galera => !mysql && has_mariadb_uid(features.version),
            Jobs if mysql => version_at_least(features.version, [5, 7, 0]),
            Jobs => has_mariadb_uid(features.version),
        };
        if supports { Availability::Available } else { Availability::Unsupported }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MysqlDataset {
    Tables,
    Indexes,
    Columns,
    ForeignKeys,
    Checks,
    Objects,
    Triggers,
    Partitions,
    Statistics,
    ColumnHistograms,
    Sequences,
    Settings,
    StatementCounters,
    SlowLog,
    SummaryQuantiles,
    HistogramBuckets,
    Processlist,
    Activity,
    LockWaits,
    Status,
    InnodbMetrics,
    FileIo,
    TableIo,
    Waits,
    OpenTransactions,
    Replication,
    GroupReplication,
    Galera,
    Jobs,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReadScope {
    pub database: Option<DatabaseIdentity>,
    pub member: Option<SharedResourceIdentity>,
    pub flavor: Flavor,
    /// Native group authenticated by the same replication reader.
    pub group_id: Option<String>,
}

impl ReadScope {
    pub fn database_name(&self) -> Option<&str> {
        self.database.as_ref().map(|database| database.database.as_str())
    }

    fn matches(&self, target: &CollectionTarget, partition: &SourcePartition, scope: Scope) -> bool {
        if target.engine() != ID
            || !partition.is_valid_for(target)
            || self
                .member
                .as_ref()
                .is_some_and(|member| member.engine != ID || member.kind != SharedResourceKind::Instance)
        {
            return false;
        }
        let partition_member = match partition {
            SourcePartition::Target => None,
            SourcePartition::InstanceLocal { member, .. } => member.as_ref(),
        };
        if partition_member != self.member.as_ref() {
            return false;
        }
        match target {
            CollectionTarget::Database(database) => {
                self.database.as_ref() == Some(database)
                    && label(&database.database)
                    && scope != Scope::SharedInstance
                    && (scope != Scope::DatabaseOnMember || self.member.is_some())
            }
            CollectionTarget::Shared(member) => {
                scope != Scope::Database
                    && scope != Scope::DatabaseOnMember
                    && self.database.is_none()
                    && self.member.as_ref() == Some(member)
            }
            CollectionTarget::ConfiguredConnection(_) => false,
        }
    }
}

pub trait ReadWitness {
    fn native_scope(&self) -> &ReadScope;
}
impl ReadWitness for ReadScope {
    fn native_scope(&self) -> &ReadScope {
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Database,
    DatabaseOnMember,
    Instance,
    SharedInstance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Population {
    Catalog,
    Window,
    Cumulative,
    Point,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sharing {
    Catalog,
    Measurements,
    Projection,
}

#[derive(Clone)]
pub struct Read {
    pub source: &'static str,
    pub dataset: MysqlDataset,
    pub availability: AvailabilityRule,
    pub scope: Scope,
    pub population: Population,
    pub sharing: Sharing,
    pub row_limit: u32,
    pub budget: fn() -> CollectionBudget,
}

impl Read {
    pub fn source_id(&self) -> Result<SourceId> {
        SourceId::parse(self.source)
    }

    pub fn require(&self, server: ServerFeatures<'_>) -> Result<()> {
        if self.availability.available(server) == Availability::Available {
            return Ok(());
        }
        Err(Error::new(ErrorCode::Unsupported, t!("collection.unsupported")))
    }

    pub fn bounded(&self, caller: &CollectionBudget) -> Result<CollectionBudget> {
        caller.validate()?;
        let native = (self.budget)();
        Ok(caller.intersection(&CollectionBudget {
            page_rows: native.page_rows.min(self.row_limit),
            max_snapshot_rows: native.max_snapshot_rows.min(self.row_limit),
            ..native
        }))
    }
}

/// Arguments to a declared SQL body. Database names, clocks, digests and row-limit binds stay out of query text.
pub struct SqlInputs<'a> {
    pub server: ServerFeatures<'a>,
    pub max_rows: u32,
    pub statement_columns: &'a std::collections::BTreeSet<String>,
    pub digest_cpu_enabled: bool,
    pub histogram_digests: &'a [String],
    pub slow_log_upper_bound: bool,
    pub group_layout: Option<&'a operations::GroupLayout>,
}

impl Read {
    /// Build this read's fixed projection. The provider still intersects its own session budget and binds parameters.
    pub fn statements(&self, inputs: &SqlInputs<'_>) -> Result<Vec<String>> {
        self.require(inputs.server)?;
        if inputs.max_rows == 0 {
            return Err(invalid());
        }
        let limit = inputs.max_rows.min(self.row_limit);
        let (flavor, version) = (inputs.server.flavor, inputs.server.version);
        let statement = match self.dataset {
            MysqlDataset::Tables => catalog::Kind::Tables.query(flavor, version, limit as usize),
            MysqlDataset::Indexes => catalog::Kind::Indexes.query(flavor, version, limit as usize),
            MysqlDataset::Columns => catalog::Kind::Columns.query(flavor, version, limit as usize),
            MysqlDataset::ForeignKeys => catalog::Kind::ForeignKeys.query(flavor, version, limit as usize),
            MysqlDataset::Checks => catalog::Kind::Checks.query(flavor, version, limit as usize),
            MysqlDataset::Objects => catalog::Kind::Objects.query(flavor, version, limit as usize),
            MysqlDataset::Triggers => catalog::Kind::Triggers.query(flavor, version, limit as usize),
            MysqlDataset::Partitions => catalog::Kind::Partitions.query(flavor, version, limit as usize),
            MysqlDataset::Statistics => catalog::Kind::Statistics.query(flavor, version, limit as usize),
            MysqlDataset::ColumnHistograms => catalog::Kind::Histograms.query(flavor, version, limit as usize),
            MysqlDataset::Sequences => catalog::Kind::Sequences.query(flavor, version, limit as usize),
            MysqlDataset::Settings => operations::settings_query(flavor),
            MysqlDataset::StatementCounters => {
                if inputs.statement_columns.is_empty() {
                    return Ok(vec![workload::DIGEST_COLUMNS_QUERY.into()]);
                }
                workload::statement_counters_query(inputs.statement_columns, inputs.digest_cpu_enabled, limit)?
            }
            MysqlDataset::SlowLog => workload::slow_log_query(inputs.slow_log_upper_bound, limit),
            MysqlDataset::SummaryQuantiles => workload::summary_query(inputs.statement_columns, limit as usize)?,
            MysqlDataset::HistogramBuckets => workload::histogram_query(inputs.histogram_digests, limit as usize)?,
            MysqlDataset::Processlist => activity::PROCESSLIST.into(),
            MysqlDataset::Activity => activity::instrumented_query(limit + 1),
            MysqlDataset::LockWaits => match flavor {
                Flavor::Mysql if flavor.version_at_least(version, [8, 0, 0]) => activity::MYSQL_DATA_LOCKS,
                Flavor::Mysql | Flavor::Mariadb => activity::MARIADB_INNODB_LOCKS,
            }
            .into(),
            MysqlDataset::Status => operations::global_status_query(),
            MysqlDataset::InnodbMetrics => operations::innodb_query(flavor, version, limit as usize),
            MysqlDataset::FileIo => format!("/* culprit */ {} LIMIT {limit}", operations::FILES_QUERY),
            MysqlDataset::TableIo => operations::TABLE_IO_QUERY.into(),
            MysqlDataset::Waits => format!("/* culprit */ {} LIMIT {limit}", operations::WAITS_QUERY),
            MysqlDataset::OpenTransactions => operations::TRANSACTIONS_QUERY.into(),
            MysqlDataset::Replication => format!("/* culprit */ {}", operations::replication_query(flavor, version)),
            MysqlDataset::GroupReplication => {
                let Some(layout) = inputs.group_layout else {
                    return Ok(vec![operations::GROUP_LAYOUT.into()]);
                };
                use operations::GroupKind;
                return Ok([(layout.members(), GroupKind::Members), (layout.statistics(), GroupKind::Statistics)]
                    .into_iter()
                    .filter(|(available, _)| *available)
                    .map(|(_, kind)| layout.query(kind))
                    .collect());
            }
            MysqlDataset::Galera => operations::galera_status_query(),
            MysqlDataset::Jobs => {
                return Ok(vec![jobs::layout_query(), jobs::configuration_query(flavor), jobs::events_query(flavor)]);
            }
        };
        Ok(vec![statement])
    }
}

pub trait DeclaredRead: EngineTypes<Target = ReadScope, Dataset = MysqlDataset>
where
    Self::Scope: ReadWitness,
{
    const READ: Read;
    fn valid_row(scope: &Self::Scope, row: &Self::Row) -> bool;

    fn expected_sample_source(_row: &Self::Row) -> &'static str {
        Self::READ.source
    }

    fn observed_clock(_row: &Self::Row) -> Option<&str> {
        None
    }

    fn validate(read: &CapturedRead<Self>, budget: &CollectionBudget) -> Result<()>
    where
        Self: Sized,
    {
        read.validate()?;
        let description = &read.description;
        if !description.scope.native_scope().matches(&description.target, &description.partition, Self::READ.scope)
            || description.source.as_str() != Self::READ.source
            || matches!(description.observation, ObservationFrame::History { .. })
                && Self::READ.population != Population::Window
            || read.rows.iter().any(|sample| {
                sample.source != Self::expected_sample_source(&sample.row)
                    || Self::observed_clock(&sample.row).is_some_and(|clock| clock != sample.observed_at.as_str())
                    || !Self::valid_row(&description.scope, &sample.row)
            })
        {
            return Err(invalid());
        }
        if read.rows.len() > Self::READ.bounded(budget)?.max_snapshot_rows as usize {
            return Err(culprit_protocol::CollectionStop::RowLimit.error());
        }
        Ok(())
    }
}

fn activity_budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 20,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::upper_limits()
    }
}
fn group_budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 23,
        max_snapshot_rows: 256,
        page_rows: 64,
        page_bytes: 256 * 1024,
        total_bytes: 1024 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::default()
    }
}
fn galera_budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 17,
        max_snapshot_rows: 1,
        page_rows: 1,
        page_bytes: 32 * 1024,
        total_bytes: 32 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::default()
    }
}

fn distribution_budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 24,
        page_bytes: 1024 * 1024,
        total_bytes: 8 * 1024 * 1024,
        max_sql_bytes: 16 * 1024,
        statement_timeout_ms: 2_000,
        total_timeout_ms: 10_000,
        ..CollectionBudget::upper_limits()
    }
}

macro_rules! reads {
    ($($name:ident: $dataset:ident, $source:expr, $row:ty, $check:expr,
       $availability:ident, $scope:ident, $population:ident, $sharing:ident, $rows:expr, $budget:expr $(, clock = $clock:ident)?;)+) => {
        $(
            pub struct $name;
            impl EngineTypes for $name {
                type Row = $row;
                type Scope = ReadScope;
                type Target = ReadScope;
                type Dataset = MysqlDataset;
            }
            impl DeclaredRead for $name {
                const READ: Read = Read {
                    source: $source, dataset: MysqlDataset::$dataset, availability: AvailabilityRule::$availability,
                    scope: Scope::$scope, population: Population::$population, sharing: Sharing::$sharing, row_limit: $rows,
                    budget: $budget,
                };
                fn valid_row(scope: &ReadScope, row: &Self::Row) -> bool { ($check)(scope, row) }

                $(fn observed_clock(row: &Self::Row) -> Option<&str> { Some(row.$clock.as_str()) })?
            }
        )+
        pub const READS: &[Read] = &[$($name::READ),+, GroupReplication::READ, jobs::ScheduledEvents::READ];
    };
}

macro_rules! catalog_row {
    ($kind:ident) => {
        |_: &ReadScope, row: &catalog::CatalogRow| row.valid_for(catalog::Kind::$kind)
    };
}

const NATIVE: fn() -> CollectionBudget = CollectionBudget::upper_limits;
reads! {
    Tables: Tables, catalog::Kind::Tables.source(), catalog::CatalogRow, catalog_row!(Tables), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    Indexes: Indexes, catalog::Kind::Indexes.source(), catalog::CatalogRow, catalog_row!(Indexes), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    Columns: Columns, catalog::Kind::Columns.source(), catalog::CatalogRow, catalog_row!(Columns), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    ForeignKeys: ForeignKeys, catalog::Kind::ForeignKeys.source(), catalog::CatalogRow, catalog_row!(ForeignKeys), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    Checks: Checks, catalog::Kind::Checks.source(), catalog::CatalogRow, catalog_row!(Checks), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    Objects: Objects, catalog::Kind::Objects.source(), catalog::CatalogRow, catalog_row!(Objects), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    Triggers: Triggers, catalog::Kind::Triggers.source(), catalog::CatalogRow, catalog_row!(Triggers), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    Partitions: Partitions, catalog::Kind::Partitions.source(), catalog::CatalogRow, catalog_row!(Partitions), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    Statistics: Statistics, catalog::Kind::Statistics.source(), catalog::CatalogRow, catalog_row!(Statistics), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    ColumnHistograms: ColumnHistograms, catalog::Kind::Histograms.source(), catalog::CatalogRow, catalog_row!(Histograms), ColumnHistogram, Database, Catalog, Catalog, 100_000, NATIVE;
    Sequences: Sequences, catalog::Kind::Sequences.source(), catalog::CatalogRow, catalog_row!(Sequences), Native, Database, Catalog, Catalog, 100_000, NATIVE;
    Settings: Settings, "global_variables", operations::SettingRow, |scope: &ReadScope, row: &operations::SettingRow| row.valid_for(scope.flavor), Native, Instance, Point, Projection, 100_000, NATIVE;
    StatementCounters: StatementCounters, workload::SUMMARY, workload::DigestRow, |scope: &ReadScope, row: &workload::DigestRow| scope.database_name().is_some_and(|database| row.valid_for(database)), Instrumented, Database, Cumulative, Projection, 100_000, NATIVE, clock = observed_at;
    SlowLog: SlowLog, workload::SLOW_LOG, workload::SlowLogRow, |scope: &ReadScope, row: &workload::SlowLogRow| scope.database_name().is_some_and(|database| row.valid_for(database)), SlowLog, Database, Window, Projection, 10_000, NATIVE, clock = observed_at;
    SummaryQuantiles: SummaryQuantiles, workload::SUMMARY, workload::SummaryRow, |scope: &ReadScope, row: &workload::SummaryRow| scope.database_name().is_some_and(|database| row.valid_for(database)), SummaryQuantiles, Database, Point, Measurements, 128, distribution_budget, clock = observed_at;
    HistogramBuckets: HistogramBuckets, workload::HISTOGRAM, workload::HistogramRow, |scope: &ReadScope, row: &workload::HistogramRow| scope.database_name().is_some_and(|database| row.valid_for(database)), StatementHistogram, Database, Point, Measurements, 4096, distribution_budget, clock = observed_at;
    Processlist: Processlist, "information_schema.processlist", activity::ActivityRow, |scope: &ReadScope, row: &activity::ActivityRow| scope.database_name().is_some_and(|database| row.valid_for(database, false)), Native, Database, Point, Projection, 10_000, NATIVE, clock = observed_at;
    Activity: Activity, activity::SOURCE, activity::ActivityRow, |scope: &ReadScope, row: &activity::ActivityRow| scope.database_name().is_some_and(|database| row.valid_for(database, true)), Instrumented, Database, Point, Projection, 500, activity_budget, clock = observed_at;
    LockWaits: LockWaits, "innodb-lock-waits", activity::LockWaitRow, |_: &ReadScope, row: &activity::LockWaitRow| row.is_valid(), Native, Instance, Point, Projection, 128, NATIVE;
    Status: Status, operations::GLOBAL_STATUS, operations::StatusRow, |_: &ReadScope, row: &operations::StatusRow| row.spec().is_some(), Native, Instance, Cumulative, Measurements, 128, NATIVE;
    InnoDbMetrics: InnodbMetrics, operations::INNODB_METRICS, operations::InnoDbMetricRow, |_: &ReadScope, row: &operations::InnoDbMetricRow| row.is_valid(), Native, Instance, Point, Measurements, 128, NATIVE, clock = observed_at;
    FileIo: FileIo, operations::FILES, operations::FileIoRow, |_: &ReadScope, row: &operations::FileIoRow| label(&row.file) && label(&row.event), Instrumented, Instance, Cumulative, Projection, 100_000, NATIVE;
    TableIo: TableIo, operations::TABLE_IO, operations::TableIoRow, |_: &ReadScope, row: &operations::TableIoRow| label(&row.table), Instrumented, Database, Cumulative, Projection, 100_000, NATIVE;
    Waits: Waits, operations::WAITS, operations::WaitRow, |_: &ReadScope, row: &operations::WaitRow| row.is_valid(), Instrumented, Instance, Cumulative, Measurements, 100_000, NATIVE;
    OpenTransactions: OpenTransactions, operations::TRANSACTIONS, operations::TransactionRow, |_: &ReadScope, row: &operations::TransactionRow| label(&row.id) && label(&row.state), Native, Instance, Point, Projection, 100_000, NATIVE;
    Replication: Replication, "replica-status", operations::ReplicationRow, |_: &ReadScope, row: &operations::ReplicationRow| row.is_valid(), Native, Instance, Point, Projection, 128, NATIVE;
    Galera: Galera, GALERA_SOURCE, crate::galera::MariadbGaleraPoint, |scope: &ReadScope, row: &crate::galera::MariadbGaleraPoint| scope.flavor == Flavor::Mariadb && scope.member.as_ref().is_some_and(crate::galera::is_galera_member) && row.is_valid(), Galera, SharedInstance, Point, Projection, 1, galera_budget;
}

pub struct GroupReplication;
impl EngineTypes for GroupReplication {
    type Row = crate::group_replication::GroupRow;
    type Scope = ReadScope;
    type Target = ReadScope;
    type Dataset = MysqlDataset;
}
impl DeclaredRead for GroupReplication {
    const READ: Read = Read {
        source: GROUP_REPLICATION_SOURCE,
        dataset: MysqlDataset::GroupReplication,
        availability: AvailabilityRule::GroupReplication,
        scope: Scope::SharedInstance,
        population: Population::Point,
        sharing: Sharing::Projection,
        row_limit: 256,
        budget: group_budget,
    };
    fn valid_row(scope: &ReadScope, row: &Self::Row) -> bool {
        scope.group_id.as_deref().zip(scope.member.as_ref()).is_some_and(|(group, member)| {
            scope.flavor == Flavor::Mysql
                && crate::instance::identifies(Flavor::Mysql, member)
                && row.validate_for(group, &member.native.id).is_ok()
        })
    }
    fn expected_sample_source(row: &Self::Row) -> &'static str {
        row.point.source()
    }
    fn observed_clock(row: &Self::Row) -> Option<&str> {
        Some(row.point.observed_at())
    }
}

pub const RECIPES: &[(MysqlDataset, &str, u32)] = &[
    (MysqlDataset::Activity, "mysql.activity", 3),
    (MysqlDataset::StatementCounters, "mysql.statement-counters", 2),
    (MysqlDataset::Status, "mysql.operational", 5),
    (MysqlDataset::Replication, "mysql.replication", 2),
    (MysqlDataset::Settings, "mysql.settings", 2),
    (MysqlDataset::SummaryQuantiles, "mysql.runtime-distributions", 1),
    (MysqlDataset::GroupReplication, "mysql.group-replication", 1),
    (MysqlDataset::Galera, "mariadb.galera", 1),
    (MysqlDataset::Jobs, "mysql.jobs", 1),
    (MysqlDataset::OpenTransactions, "mysql.cleanup", 1),
    (MysqlDataset::Tables, "mysql.tables", 1),
    (MysqlDataset::Indexes, "mysql.indexes", 1),
    (MysqlDataset::Columns, "mysql.columns", 1),
    (MysqlDataset::ForeignKeys, "mysql.foreign-keys", 1),
    (MysqlDataset::Checks, "mysql.check-constraints", 1),
    (MysqlDataset::Objects, "mysql.objects", 1),
    (MysqlDataset::Triggers, "mysql.triggers", 1),
    (MysqlDataset::Partitions, "mysql.partitions", 1),
    (MysqlDataset::Statistics, "mysql.statistics", 1),
    (MysqlDataset::Sequences, "mysql.sequences", 1),
];

/// Strict binary-driver fields keep an absent column distinct from native NULL.
pub trait NativeEvidenceRow {
    fn has_column(&self, field: &str) -> bool;
    fn unsigned(&self, field: &str) -> Result<Option<u64>>;
    fn native_text(&self, field: &str) -> Result<Option<String>>;
}

/// Forgiving row access for interactive and scan projections where servers vary in column formatting.
pub trait ScanRow: NativeEvidenceRow {
    fn text(&self, field: &str) -> Option<String>;
    fn first_text(&self) -> Option<String>;
    fn number(&self, field: &str) -> Option<f64>;
    fn flag(&self, field: &str) -> bool;
    fn string(&self, field: &str) -> String {
        self.text(field).unwrap_or_default()
    }
}

pub(crate) fn row_text(row: &impl NativeEvidenceRow, field: &str) -> Result<String> {
    row.native_text(field)?.filter(|value| !value.is_empty()).ok_or_else(invalid)
}

pub(crate) fn row_integer(row: &impl NativeEvidenceRow, field: &str) -> Result<u64> {
    row.unsigned(field)?.ok_or_else(invalid)
}

pub(crate) fn row_flag(row: &impl NativeEvidenceRow, field: &str) -> Result<bool> {
    match row_integer(row, field)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid()),
    }
}

pub(crate) fn row_enabled(row: &impl NativeEvidenceRow, field: &str) -> Result<bool> {
    match row_text(row, field)?.as_str() {
        "YES" => Ok(true),
        "NO" => Ok(false),
        _ => Err(invalid()),
    }
}
