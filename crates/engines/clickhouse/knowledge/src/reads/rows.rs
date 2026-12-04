//! Native projections of declared statements and their pure normalization.
use culprit_model::{
    Result,
    catalog::{ColumnInfo, TableStat},
    plan::{DefinitionPayload, PayloadUnavailable},
    workload::{QueryTrend, Timeline, TimelineSource, Workload},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

use super::{Identity, Window, instant, invalid_response, parse_utc};
use crate::evidence::*;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct TableRow {
    pub node: String,
    pub database: String,
    pub name: String,
    pub engine: String,
    pub total_rows: Option<u64>,
    pub total_bytes: Option<u64>,
    pub has_primary_key: u8,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ColumnRow {
    pub node: String,
    pub database: String,
    pub table: String,
    pub name: String,
    #[serde(rename = "type")]
    pub data_type: String,
    pub position: u32,
    pub default_kind: String,
}
impl TableRow {
    pub fn stat(self, owner: &Identity) -> Result<TableStat> {
        if self.node != owner.node || self.database != owner.database {
            return Err(invalid_response());
        }
        Ok(TableStat {
            schema: self.database,
            name: self.name,
            kind: Some(self.engine),
            rows: self.total_rows.map(|n| n as f64),
            total_bytes: self.total_bytes.map(|n| n as f64),
            has_primary_key: self.has_primary_key != 0,
            data_bytes: None,
            index_bytes: None,
            is_heap: None,
            seq_scans: None,
            seq_rows_read: None,
            index_scans: None,
            inserts: None,
            updates: None,
            deletes: None,
            dead_rows: None,
            modifications_since_analyze: None,
            last_vacuum: None,
            last_analyze: None,
            forwarded_records: None,
            xid_age: None,
            forwarded_fetches: None,
            storage: None,
            in_row_bytes: None,
            lob_bytes: None,
            overflow_bytes: None,
            partition_of: None,
            counters_since: None,
            definition: None,
        })
    }
}
impl ColumnRow {
    pub fn info(self, owner: &Identity) -> Result<ColumnInfo> {
        if self.node != owner.node || self.database != owner.database {
            return Err(invalid_response());
        }
        let nullable =
            self.data_type.starts_with("Nullable(") || self.data_type.starts_with("LowCardinality(Nullable(");
        Ok(ColumnInfo {
            schema: self.database,
            table: self.table,
            name: self.name,
            data_type: self.data_type,
            nullable,
            default: None,
            generated: matches!(self.default_kind.as_str(), "MATERIALIZED" | "ALIAS"),
            ordinal: self.position,
        })
    }
}
/// Unnamed ClickHouse tuples arrive in their declared SQL column order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ExampleRow {
    pub query_id: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub elapsed_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_bytes: u64,
    pub profile: std::collections::BTreeMap<String, u64>,
    pub tables: Vec<String>,
    pub endpoint: Option<String>,
}
impl ExampleRow {
    fn execution(&self, owner: &Identity, family: &str) -> ClickHouseExecution {
        ClickHouseExecution {
            tables: self.tables.clone(),
            endpoint: self.endpoint.clone(),
            focus: ClickHouseRequestIdentity {
                node: owner.node.clone(),
                database: owner.database.clone(),
                query_id: self.query_id.clone(),
                started_us: self.started_us,
                ended_us: self.ended_us,
            },
            family: family.into(),
            outcome: "QueryFinish".into(),
            exception_code: 0,
            query_duration_ms: self.elapsed_ms,
            read_rows: self.read_rows,
            read_bytes: self.read_bytes,
            written_rows: self.written_rows,
            written_bytes: self.written_bytes,
            memory_usage: self.memory_bytes,
            profile: self.profile.clone(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct FamilyRow {
    pub node: String,
    pub family: String,
    pub executions: u64,
    pub failures: u64,
    pub elapsed_ms: u64,
    pub max_ms: u64,
    pub rows_read: u64,
    pub bytes_read: u64,
    pub rows_returned: u64,
    pub first_started: String,
    pub last_started: String,
    pub sample_sql: String,
    pub sample_complete: u8,
    pub population_executions: u64,
    pub population_elapsed_ms: u64,
    pub population_families: u64,
    pub max_memory_bytes: u64,
    pub cpu_samples: u64,
    pub total_cpu_us: u64,
    pub latency_samples: u64,
    pub p95_ms: Option<f64>,
    pub examples: Vec<ExampleRow>,
}
impl FamilyRow {
    pub fn population(&self) -> ClickHousePopulation {
        ClickHousePopulation {
            executions: self.population_executions,
            elapsed_ms: self.population_elapsed_ms,
            families: self.population_families,
        }
    }
    pub fn fact(&self, owner: &Identity, window: &Window, sample: DefinitionPayload) -> Result<ClickHouseQueryFamily> {
        if self.node != owner.node || self.executions == 0 {
            return Err(invalid_response());
        }
        Ok(ClickHouseQueryFamily {
            resources: Some(Box::new(ClickHouseQueryResources {
                bytes_read: self.bytes_read,
                max_memory_bytes: self.max_memory_bytes,
                cpu_samples: self.cpu_samples,
                total_cpu_us: self.total_cpu_us,
                latency_samples: self.latency_samples,
                p95_ms: self.p95_ms,
                examples: self.examples.iter().map(|e| e.execution(owner, &self.family)).collect(),
            })),
            node: self.node.clone(),
            database: owner.database.clone(),
            family: self.family.clone(),
            from: instant(window.start),
            until: instant(window.end),
            first_seen: instant(parse_utc(&self.first_started)?),
            last_seen: instant(parse_utc(&self.last_started)?),
            population: self.population(),
            sample,
            executions: self.executions,
            failures: self.failures,
            elapsed_ms: self.elapsed_ms,
            max_ms: self.max_ms,
            rows_read: self.rows_read,
            bytes_read: self.bytes_read,
            rows_returned: self.rows_returned,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ExecutionRow {
    pub endpoint: Option<String>,
    pub node: String,
    pub query_id: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub family: String,
    pub outcome: String,
    pub exception_code: u32,
    pub exception_name: String,
    pub query_duration_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_usage: u64,
    pub profile: BTreeMap<String, u64>,
    pub tables: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ProcessRow {
    pub node: String,
    pub user: String,
    pub query_id: String,
    pub database: String,
    pub elapsed_us: i64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_bytes: Option<u64>,
    pub cpu_us: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct LiveProcessRow {
    pub node: String,
    pub query_id: String,
    pub user: String,
    pub current_database: String,
    pub elapsed: f64,
    pub cpu_ms: Option<f64>,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub memory_usage: u64,
    pub sql_text: String,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct TerminalPlanRow {
    pub query_id: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub plan_bytes: u64,
    pub payload: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct TimelineRow {
    pub node: String,
    pub bucket: usize,
    pub family: String,
    pub executions: u64,
    pub elapsed_ms: u64,
}

impl FamilyRow {
    pub fn archive(&self, owner: &Identity, window: &Window) -> Result<ClickHouseQueryFamily> {
        // A truncated token cannot be redacted. Keep the numeric family without its statement.
        let sample = if self.sample_sql.is_empty() {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }
        } else if self.sample_complete != 1 {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
        } else {
            DefinitionPayload::sql_with_grammar(&self.sample_sql, culprit_clickhouse_portable::PROFILE.grammar)
        };
        self.fact(owner, window, sample)
    }
}

/// The scan sends a bounded number of raw live statements to the owner-facing view.
impl LiveProcessRow {
    pub fn matches_owner(&self, owner: &Identity) -> bool {
        self.node == owner.node && self.current_database == owner.database
    }

    pub fn redact_for_sharing(&mut self, opaque: fn(&str) -> String) {
        self.node = opaque(&self.node);
        self.query_id = opaque(&self.query_id);
        self.user = opaque(&self.user);
        self.sql_text =
            culprit_model::sql::redact_sql_with_grammar(&self.sql_text, culprit_clickhouse_portable::PROFILE.grammar);
    }
}

impl ExecutionRow {
    pub fn observation(self, focus: &ClickHouseRequestIdentity) -> Result<ClickHouseExecution> {
        if self.node != focus.node
            || self.query_id != focus.query_id
            || self.started_us != focus.started_us
            || self.ended_us != focus.ended_us
        {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        }
        let point = ClickHouseExecution {
            focus: focus.clone(),
            tables: self.tables,
            endpoint: self.endpoint,
            family: self.family,
            outcome: self.outcome,
            exception_code: self.exception_code,
            query_duration_ms: self.query_duration_ms,
            read_rows: self.read_rows,
            read_bytes: self.read_bytes,
            written_rows: self.written_rows,
            written_bytes: self.written_bytes,
            memory_usage: self.memory_usage,
            profile: self.profile,
        };
        if !point.is_valid() {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        Ok(point)
    }
}

impl TerminalPlanRow {
    pub fn matches(&self, request: &ClickHouseRequestIdentity) -> bool {
        self.query_id == request.query_id && self.started_us == request.started_us && self.ended_us == request.ended_us
    }

    pub fn payload(&self, max_bytes: u32) -> Result<Option<&str>> {
        if self.plan_bytes > u64::from(max_bytes) {
            return if self.payload.is_empty() { Ok(None) } else { Err(invalid_response()) };
        }
        if self.plan_bytes != self.payload.len() as u64 {
            return Err(invalid_response());
        }
        Ok(Some(&self.payload))
    }
}

const MAX_BUCKETS: i64 = 72;
const MAX_FAMILIES: usize = 32;
const MIN_BUCKET_SECONDS: i64 = 60;

pub struct TimelineRead<'a> {
    window: &'a Window,
    width: i64,
    count: usize,
    trends: BTreeMap<String, QueryTrend>,
}
impl<'a> TimelineRead<'a> {
    pub fn new(window: &'a Window, workload: &Workload) -> Result<Self> {
        let duration = (window.end - window.start).num_seconds();
        if duration <= 0 {
            return Err(invalid_response());
        }
        let width = ((duration + MAX_BUCKETS - 1) / MAX_BUCKETS).max(MIN_BUCKET_SECONDS);
        let count = ((duration + width - 1) / width) as usize;
        let mut trends = BTreeMap::new();
        let empty = QueryTrend { time_ms: vec![Some(0.0); count], executions: vec![Some(0.0); count] };
        for query in workload.queries.iter().take(MAX_FAMILIES) {
            let family = query.id.parse::<u64>().map_err(|_| invalid_response())?;
            trends.insert(family.to_string(), empty.clone());
        }
        Ok(Self { window, width, count, trends })
    }

    pub fn parameters(&self) -> super::Parameters {
        let ids = self.trends.keys().cloned().collect::<Vec<_>>().join(",");
        let mut params = self.window.parameters(0);
        params.extend([("width_us", (self.width * 1_000_000).to_string()), ("families", format!("[{ids}]"))]);
        params
    }

    pub fn attach(mut self, rows: Vec<TimelineRow>, owner: &Identity, workload: &mut Workload) -> Result<()> {
        let mut elapsed = vec![0.0; self.count];
        let mut executions = vec![0.0; self.count];
        let mut buckets = BTreeSet::new();
        for row in rows {
            if row.node != owner.node
                || row.bucket >= self.count
                || row.executions == 0
                || !buckets.insert((row.bucket, row.family.clone()))
            {
                return Err(invalid_response());
            }
            elapsed[row.bucket] += row.elapsed_ms as f64;
            executions[row.bucket] += row.executions as f64;
            if !row.family.is_empty() {
                let trend = self.trends.get_mut(&row.family).ok_or_else(invalid_response)?;
                trend.time_ms[row.bucket] = Some(row.elapsed_ms as f64);
                trend.executions[row.bucket] = Some(row.executions as f64);
            }
        }
        if elapsed.iter().sum::<f64>() != workload.total_time_ms
            || executions.iter().sum::<f64>() != workload.total_executions
            || workload.queries.iter().take(MAX_FAMILIES).any(|query| {
                !self.trends.get(&query.id).is_some_and(|trend| {
                    trend.time_ms.iter().flatten().sum::<f64>() == query.total_time_ms
                        && trend.executions.iter().flatten().sum::<f64>() == query.executions
                })
            })
        {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::QueryFailed,
                culprit_model::message!("provider.clickhouse.window_changed"),
            ));
        }
        for query in &mut workload.queries {
            query.trend = self.trends.remove(&query.id);
        }
        workload.timeline = Some(Timeline {
            source: TimelineSource::TerminalQueryLog,
            starts: (0..self.count)
                .map(|i| instant(self.window.start + chrono::TimeDelta::seconds(self.width * i as i64)))
                .collect(),
            end: instant(self.window.end),
            unknown: Some(executions.iter().map(|n| *n == 0.0).collect()),
            time_ms: elapsed.into_iter().map(Some).collect(),
            executions: executions.into_iter().map(Some).collect(),
        });
        Ok(())
    }
}
