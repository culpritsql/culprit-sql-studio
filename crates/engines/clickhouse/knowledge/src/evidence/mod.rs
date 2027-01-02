//! Node-local ClickHouse system table records. The text of a statement is saved without its values, and no row has the
//! free text of an error.
use crate::reads::{self, DeclaredRead, SystemRow, declaration, every_read};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{
    DatabaseIdentity, DatabaseLocation, MeasurementScope, NativeIdentity, ObservationBounds, Result,
    ids::valid_evidence_key as valid_key,
    plan::{DefinitionPayload, digest},
};
use culprit_protocol::{
    CollectionStop,
    declared_reads::{self, AnyRow, Shared, Texts},
};
use serde::{Deserialize, Serialize};
use std::ops::RangeInclusive;
use ts_rs::TS;

/// The reads for slow executions and for slower ones look no further back, however much a scan asks for.
pub const CLICKHOUSE_RECENT_WINDOW: TimeDelta = TimeDelta::minutes(15);

mod execution_pressure;
pub use execution_pressure::{ClickHousePressureEvent, MIN_PRESSURE_EXECUTION_MS};
mod fact;
#[cfg(test)]
pub(crate) use fact::tests::request_work;
pub use fact::{CapturedFact, ClickhouseFact};
mod acquisition;
pub use acquisition::ClickHouseAcquisition;
mod execution_context;
pub use execution_context::{
    CLICKHOUSE_REGRESSION_DELTA_MS, CLICKHOUSE_REGRESSION_FACTOR, CLICKHOUSE_REGRESSION_MIN_RUNS,
    CLICKHOUSE_SLOW_VIEW_MS,
};
mod activity;
pub use activity::{
    ActivityClocks, CURRENT_REQUEST_WORK, CurrentRequestWork, RequestCounters, RequestWorkDeclaration,
    RequestWorkScope, Unnamed, clickhouse_running_actor, clickhouse_running_statement, observed_partition,
    verifies_partition,
};
mod async_failures;
mod health;
mod pressure;
mod worker_pool;
pub use async_failures::ClickHouseInsertFailures;
pub use pressure::{ClickHouseNodePressure, ClickHousePressureMetric};
pub use worker_pool::CLICKHOUSE_WORKER_POOL_MINUTES;
mod incident;
mod logged_table;
mod node_work;
mod performance;
mod plan_comparison;
mod storage;
pub(crate) use health::{closed_minute, minute_precedes_capture};
pub use node_work::ClickHouseNodeWork;
pub(crate) use node_work::{NODE_WORK_MINUTES, NodeWorkKind};
pub use performance::{ClickHouseQueryResources, valid_clickhouse_endpoint};
pub use plan_comparison::{CLICKHOUSE_MAX_PLAN_NODES, ClickHouseOperatorShape};
mod workload;
pub use workload::{CapturedWorkload, ClickHouseLoggedWork, ClickHousePopulation, ClickHousePopulationPart};
mod sharing;
pub(crate) use incident::table_argument;
pub use incident::{CLICKHOUSE_INCIDENT_SOURCES, ClickHouseIncident, ClickHouseKind, InClickHouse, ItsOwnWork};
pub(crate) use logged_table::{names_table, plain_name};
pub(crate) use sharing::project_relation;

pub use crate::reads::{
    failures::ClickHouseCountedFailures, replication_queue::ClickHousePostponement,
    worker_pool::ClickHouseWorkerPoolMinute,
};

/// Additional pressure counters are governed by the same policy that interprets them.
pub fn clickhouse_profile_events() -> impl Iterator<Item = &'static str> {
    CLICKHOUSE_PROFILE_EVENTS
        .iter()
        .copied()
        .chain(ClickHousePressureEvent::ALL.iter().map(|event| event.native_name()))
}

pub const CLICKHOUSE_PROFILE_EVENTS: &[&str] = &[
    "UserTimeMicroseconds",
    "SystemTimeMicroseconds",
    "OSCPUWaitMicroseconds",
    "OSIOWaitMicroseconds",
    "SelectedParts",
    "SelectedMarks",
    "ExternalAggregationWritePart",
    "ExternalSortWritePart",
    "DiskReadElapsedMicroseconds",
    "NetworkReceiveElapsedMicroseconds",
];

/// Every kind of observation comes from the table of the reads, with the name of the read that has it. The collector and
/// Studio's coverage take the names from here, so nobody has to list them again.
macro_rules! every_observation {
    (
        scan { $($scan:ty;)* }
        poll { $($poll:ty;)* }
        saved { $($read:ty => $variant:ident($($row:ident)::+);)* }
        computed { $($computed:ident($($computed_row:ident)::+) from $of:ty;)* }
    ) => {
        $(pub use $($row)::+;)*

        every_observation! {
            $($variant($($row)::+) of $read;)*
            $($computed($($computed_row)::+) of $of;)*
        }
    };
    ($($variant:ident($row:ty) of $read:ty;)*) => {
        #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
        #[serde(rename_all = "kebab-case", tag = "kind", content = "observation")]
        #[derive(culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
        pub enum ClickHouseObservation { $($variant($row)),* }

        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
        #[serde(rename_all = "kebab-case")]
        pub enum ClickHouseObservationKind { $($variant),* }

        /// The binding emitter consumes this table with the same Serde names as the native observation.
        pub const OBSERVATION_SOURCES: &[(ClickHouseObservationKind, &str)] = &[
            $((ClickHouseObservationKind::$variant, <$read as DeclaredRead>::READ.source.name)),*
        ];

        impl ClickHouseObservation {
            /// The name of the read that has such rows.
            pub(crate) fn source(&self) -> &'static &'static str {
                match self { $(Self::$variant(_) => &<$read as DeclaredRead>::READ.source.name),* }
            }

            pub(crate) fn row(&self) -> &dyn reads::AnySystemRow {
                match self { $(Self::$variant(row) => row),* }
            }

            pub(crate) fn row_mut(&mut self) -> &mut dyn AnyRow {
                match self { $(Self::$variant(row) => row),* }
            }
        }

        $(
            impl From<$row> for ClickHouseObservation {
                fn from(row: $row) -> Self {
                    Self::$variant(row)
                }
            }

            impl declared_reads::ReadRow for $row {
                const TEXTS: Texts<Self> = <Self as SystemRow>::TEXTS;
                const SHARED: Shared = Shared::AfterHiding(declaration::share::<Self>);
                const SCOPE: fn(&Self) -> MeasurementScope = |_| declaration::SCOPE;

                fn key(&self) -> Result<String> {
                    identity_key(&SystemRow::identity(self))
                }

                fn is_valid(&self) -> bool {
                    declaration::is_valid(self)
                }
            }
        )*
    };
}
every_read! { every_observation }

impl ClickHouseObservation {
    pub fn source_name(&self) -> &'static str {
        self.source()
    }

    pub fn identity(&self) -> NativeIdentity {
        reads::AnySystemRow::identity(self.row())
    }

    pub fn is_valid(&self) -> bool {
        self.row().is_valid_row()
    }
}

pub const CLICKHOUSE_PART_CONTEXT_US: i64 = 5 * 60 * 1_000_000;
/// The scan's combined payload retains per-read coverage under the declared native sources.
pub const SCAN_OBSERVATION_SOURCE: &str = "clickhouse";
pub const CLICKHOUSE_NODE_SOURCE: &str = "clickhouse-node-health-v1";
pub const CLICKHOUSE_OPERATIONAL_SOURCE: &str = "clickhouse-system-tables-v3";
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OperationalSource {
    Database,
    Node,
}

impl OperationalSource {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Database => CLICKHOUSE_OPERATIONAL_SOURCE,
            Self::Node => CLICKHOUSE_NODE_SOURCE,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Database, Self::Node].into_iter().find(|source| source.name() == name)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseRequestIdentity {
    pub node: String,
    pub database: String,
    pub query_id: String,
    pub started_us: i64,
    pub ended_us: i64,
}
impl ClickHouseRequestIdentity {
    pub fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-execution-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("query_id", &self.query_id)
            .qualified("start", self.started_us.to_string())
            .qualified("end", self.ended_us.to_string())
    }
    pub fn is_valid(&self) -> bool {
        self.identity().is_valid()
            && self.started_us > 0
            && self.ended_us >= self.started_us
            && DateTime::<Utc>::from_timestamp_micros(self.ended_us).is_some()
    }
}
/// A client chooses the ID of its request, so one can be too long for a report, have a line break in it or be empty. This
/// begins what stands for such an ID. It's the same wherever a log has the ID.
const STANDS_FOR_AN_ID: &str = "unreadable-id-";

pub(crate) fn readable_id(id: &str) -> String {
    if valid_key(id) { id.into() } else { format!("{STANDS_FOR_AN_ID}{}", digest(id.as_bytes())) }
}

impl ClickHouseRequestIdentity {
    /// Whether the server can be asked for it by this ID.
    pub(crate) fn has_its_own_id(&self) -> bool {
        !self.query_id.starts_with(STANDS_FOR_AN_ID)
    }
}

/// What the row that leads to a run says about it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickHouseMention {
    /// Another log than the one of queries says that the server did something for it.
    Ran,
    /// Another log says that the server can't read the rows that it sent.
    SentMalformedRows,
    /// The log of queries says that its query got slower because each run read more rows.
    ReadMoreRows,
}
impl ClickHouseMention {
    /// Whether the query itself did what is wrong.
    pub(crate) fn blames_the_query(self) -> bool {
        matches!(self, Self::SentMalformedRows | Self::ReadMoreRows)
    }

    /// Whether the row has only its own time and not those of the run.
    fn is_in_another_log(self) -> bool {
        matches!(self, Self::Ran | Self::SentMalformedRows)
    }
}

/// Another log can have its entry some time before the run ends, or just after it.
const LONGEST_AFTER_A_MENTION_US: i64 = 10 * 60 * 1_000_000;
const LONGEST_BEFORE_A_MENTION_US: i64 = 60 * 1_000_000;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseInvestigation {
    pub target: DatabaseIdentity,
    pub request: ClickHouseRequestIdentity,
    /// If only another log names the run, both times of `request` are the one of its entry, and the log of queries says when
    /// the run began and ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mentioned: Option<ClickHouseMention>,
    /// Part activity is independent context. The source accepts a table only when the original exception named it.
    pub table: Option<String>,
    /// The original coordinator request from the earlier half of a recorded regression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub earlier_request: Option<ClickHouseRequestIdentity>,
}
impl ClickHouseInvestigation {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|value| digest(&value))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        self.target.engine == culprit_clickhouse_portable::ID
            && self.target.incarnation.as_deref().is_some_and(valid_key)
            && self.target.database == self.request.database
            && matches!(&self.target.location, DatabaseLocation::Server {instance:Some(node),..} if node==&self.request.node)
            && self.request.is_valid()
            && self.table.as_deref().is_none_or(culprit_model::dialect::is_valid_quoted_identifier_content)
            && self
                .earlier_request
                .as_ref()
                .is_none_or(|prior| self.table.is_none() && prior.precedes_for_plan_comparison(&self.request))
    }

    /// When the run that is asked for can have begun, and when it can have ended.
    pub fn times(&self) -> [RangeInclusive<i64>; 2] {
        let ClickHouseRequestIdentity { started_us, ended_us, .. } = self.request;
        if !self.mentioned.is_some_and(ClickHouseMention::is_in_another_log) {
            return [started_us..=started_us, ended_us..=ended_us];
        }
        let earliest = ended_us.saturating_sub(LONGEST_BEFORE_A_MENTION_US).max(0);
        [0..=started_us, earliest..=ended_us.saturating_add(LONGEST_AFTER_A_MENTION_US)]
    }

    pub fn is_about(&self, run: &ClickHouseRequestIdentity) -> bool {
        let asked = &self.request;
        let [began, ended] = self.times();
        (&run.node, &run.database, &run.query_id) == (&asked.node, &asked.database, &asked.query_id)
            && began.contains(&run.started_us)
            && ended.contains(&run.ended_us)
    }
}

/// Stable key used by the existing native observation receipts.
pub fn identity_key(identity: &NativeIdentity) -> Result<String> {
    serde_json::to_vec(identity).map(|bytes| digest(&bytes)).map_err(|_| CollectionStop::InvalidPage.error())
}

pub(crate) fn valid_profile(profile: &std::collections::BTreeMap<String, u64>) -> bool {
    profile.keys().all(|name| clickhouse_profile_events().any(|allowed| allowed == name))
}

#[cfg(test)]
pub(crate) mod tests;
