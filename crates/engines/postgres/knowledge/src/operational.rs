//! Current native PostgreSQL operational counters, database session outcomes and replication error queries.
//! Shared server views stay explicitly server-scoped.
use crate::family::{QuotedRelation, iso_micros};
use crate::instance::{Metadata, endpoint, endpoint_json_sql};
use crate::memory::{self, Access as MemoryAccess};
use crate::replication_errors::{PostgresReplicationError, SYNC_ERRORS_APART, sync_errors_sql};
use crate::row_helpers::{invalid, json_oid, text};
use culprit_model::{
    MeasurementScope, NativeIdentity, Profile, ResetMarker, Result,
    measurement::CounterUnit,
    native_counters::{CounterNature, MeasurementValue, NativeCounterSample, NativeCounterSet},
    resources::ConnectionOutcomeObservation,
    time::canonical_time,
};
use culprit_protocol::{CollectionStop, NativeRow};
use serde_json::Value;
use std::collections::BTreeMap;

pub const ARCHIVER_SOURCE: &str = "pg_stat_archiver";
pub const SESSIONS_SOURCE: &str = "pg_stat_database";
pub const CONFLICTS_SOURCE: &str = "pg_stat_database_conflicts";
pub const SUBSCRIPTIONS_SOURCE: &str = "pg_stat_subscription_stats";

pub fn sessions_values_sql(alias: &str) -> String {
    format!(
        "pg_catalog.to_jsonb({alias}) || pg_catalog.jsonb_build_object('counter_observed_at',{},'native_postmaster_started_at',{},'native_server_version_num',pg_catalog.current_setting('server_version_num'),'native_block_bytes',pg_catalog.current_setting('block_size'))",
        iso_micros("pg_catalog.clock_timestamp()"),
        iso_micros("pg_catalog.pg_postmaster_start_time()")
    )
}

pub fn sessions_query() -> String {
    format!(
        "SELECT '{SESSIONS_SOURCE}'::text AS native_source, ({})::text AS native_values FROM pg_catalog.pg_stat_database s WHERE s.datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) LIMIT 2",
        sessions_values_sql("s")
    )
}

pub fn decode_session_outcomes(row: &impl NativeRow, database: &str) -> Result<ConnectionOutcomeObservation> {
    if text(row, "native_source")? != SESSIONS_SOURCE {
        return Err(invalid());
    }
    let values: Value = serde_json::from_str(&text(row, "native_values")?).map_err(|_| invalid())?;
    if values.get(crate::connection_outcomes::DATABASE).and_then(Value::as_str) != Some(database) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let database_oid = json_oid(&values, "datid")?.to_owned();
    let started_at = values.get("native_postmaster_started_at").and_then(Value::as_str).ok_or_else(invalid)?;
    let started_at = canonical_time(started_at)?;
    let version = values
        .get("native_server_version_num")
        .and_then(Value::as_str)
        .and_then(|version| version.parse::<u32>().ok())
        .ok_or_else(invalid)?;
    let block_bytes = values
        .get("native_block_bytes")
        .and_then(Value::as_str)
        .and_then(|bytes| bytes.parse::<u32>().ok())
        .filter(|bytes| *bytes > 0)
        .ok_or_else(invalid)?;
    let counters = decode_values(
        SESSIONS_SOURCE,
        values,
        CounterReadContext { database_oid: &database_oid, started_at: &started_at, block_bytes, version },
    )?;
    Ok(ConnectionOutcomeObservation { source: SESSIONS_SOURCE.into(), counters })
}

/// The view comes with an extension, which can be missing on any version.
pub(crate) const STATEMENTS_INFO_SOURCE: &str = "pg_stat_statements_info";

/// Every source of the two operational reads, in the order of the query, with the first version that has it.
const SOURCES: &[(&str, u32)] = &[
    (SESSIONS_SOURCE, 0),
    (ARCHIVER_SOURCE, 0),
    ("pg_stat_bgwriter", 0),
    ("pg_database", 0),
    (CONFLICTS_SOURCE, 0),
    (STATEMENTS_INFO_SOURCE, 0),
    ("pg_stat_wal", 140_000),
    (memory::SOURCE_NAME, memory::MIN_VERSION),
    (SUBSCRIPTIONS_SOURCE, 150_000),
    ("pg_stat_io", 160_000),
    ("pg_stat_checkpointer", 170_000),
];

pub fn sources(meta: &Metadata) -> Vec<&'static str> {
    let has_info = meta.statements.as_ref().is_some_and(|catalog| catalog.info);
    let here = SOURCES
        .iter()
        .filter(|(source, since)| meta.version >= *since && (*source != STATEMENTS_INFO_SOURCE || has_info));
    here.map(|(source, _)| *source).collect()
}

/// What this read brings from some version of PostgreSQL.
pub fn sources_of_any_version(selection: Selection) -> impl Iterator<Item = &'static str> {
    SOURCES.iter().map(|(source, _)| *source).filter(move |source| selection.includes(source))
}

#[derive(Clone, Copy)]
pub enum Selection {
    Database,
    Instance,
}

impl Selection {
    pub fn includes(self, source: &str) -> bool {
        match self {
            Self::Database => source_scope(source) == MeasurementScope::Database,
            Self::Instance => source_scope(source) == MeasurementScope::Server,
        }
    }
}

pub fn selected_sources(meta: &Metadata, selection: Selection) -> Vec<&'static str> {
    sources(meta).into_iter().filter(|source| selection.includes(source)).collect()
}

pub fn source_scope(source: &str) -> MeasurementScope {
    if matches!(source, SESSIONS_SOURCE | CONFLICTS_SOURCE | "pg_database" | SUBSCRIPTIONS_SOURCE) {
        MeasurementScope::Database
    } else {
        MeasurementScope::Server
    }
}

/// Session rows carry the database identity. Instance counters and shared-memory
/// allocations carry the postmaster epoch, with a separate native key per allocation.
pub(crate) fn belongs_to(source: &str, set: &NativeCounterSet, database_oid: &str, started_at: &str) -> bool {
    let identity = &set.identity;
    let qualifier = |name: &str| identity.qualifiers.get(name).map(String::as_str);
    let native = if source == memory::SOURCE_NAME {
        qualifier("native_object") == Some(memory::NATIVE_OBJECT)
    } else {
        identity.id == source
    };
    native
        && set.scope == source_scope(source)
        && qualifier("postmaster_started_at") == Some(started_at)
        && qualifier("dbid") == (set.scope == MeasurementScope::Database).then_some(database_oid)
}

pub fn selected_query(
    meta: &Metadata,
    limit: usize,
    selection: Selection,
    memory_access: MemoryAccess,
    profile: &Profile,
) -> Result<String> {
    let branches = selected_sources(meta, selection)
        .into_iter()
        .filter(|name| *name != memory::SOURCE_NAME || memory_access == MemoryAccess::Available)
        .map(|name| branch(name, meta, profile))
        .collect::<Result<Vec<_>>>()?;
    // Every other source has a fixed number of rows. The subscriptions come last, and those with the most errors first.
    let errors = |name: &str| format!("coalesce((native_values::jsonb->>'{name}')::numeric,0)");
    let query = format!(
        "SELECT * FROM ({}) native_health ORDER BY CASE WHEN native_source='{SUBSCRIPTIONS_SOURCE}' THEN {}+{} END DESC NULLS FIRST LIMIT {limit}",
        branches.join(" UNION ALL "),
        errors("apply_error_count"),
        errors("sync_error_count")
    );
    if matches!(selection, Selection::Database) {
        let member =
            if meta.counter_member_access { endpoint_json_sql() } else { "SELECT NULL::jsonb AS member".into() };
        Ok(format!("WITH counter_owner AS ({member}) {query}"))
    } else {
        Ok(query)
    }
}

fn branch(name: &str, meta: &Metadata, profile: &Profile) -> Result<String> {
    if name == memory::SOURCE_NAME {
        return Ok(memory::branch_sql());
    }
    let values = match name {
        "pg_database" => "pg_catalog.jsonb_build_object('datname',s.datname,'xid_age',pg_catalog.age(s.datfrozenxid),'mxid_age',pg_catalog.mxid_age(s.datminmxid))".into(),
        SESSIONS_SOURCE => sessions_values_sql("s"),
        CONFLICTS_SOURCE => conflict_values(meta.version),
        SUBSCRIPTIONS_SOURCE => subscription_values(meta.version),
        _ => "pg_catalog.to_jsonb(s)".into(),
    };
    let filter = match name {
        SESSIONS_SOURCE | CONFLICTS_SOURCE => format!(" WHERE s.datid={}", meta.database_oid),
        "pg_database" => format!(" WHERE s.oid={}", meta.database_oid),
        SUBSCRIPTIONS_SOURCE => format!(
            " WHERE s.subid IN (SELECT oid FROM pg_catalog.pg_subscription WHERE subdbid={})",
            meta.database_oid
        ),
        _ => String::new(),
    };
    let relation = if name == "pg_stat_statements_info" {
        let schema = &meta.statements.as_ref().ok_or_else(invalid)?.schema;
        QuotedRelation::qualified(profile, schema, name)?
    } else {
        QuotedRelation::pg_catalog(profile, name)?
    };
    Ok(format!("SELECT '{name}'::text AS native_source, ({values})::text AS native_values FROM {relation} s{filter}"))
}

fn subscription_values(version: u32) -> String {
    // The native composite contains both error totals and their subscription-specific reset.
    let sum = (version >= SYNC_ERRORS_APART)
        .then(|| format!("pg_catalog.jsonb_build_object('sync_error_count',{}) || ", sync_errors_sql(version, "s")));
    format!("pg_catalog.to_jsonb(s) || {}{}", sum.unwrap_or_default(), sampling_context())
}

fn conflict_values(version: u32) -> String {
    // PostgreSQL 15+ cache and snapshot modes fetch the conflicts and the reset from the same DB statistics entry.
    // With uncached statistics the reset could change between the reads; retain the totals without that epoch.
    let reset = if version >= 150_000 {
        "CASE WHEN pg_catalog.current_setting('stats_fetch_consistency') IN ('cache','snapshot') THEN pg_catalog.pg_stat_get_db_stat_reset_time(s.datid) END"
    } else {
        // The pre-shared-memory statistics collector takes a stable snapshot on first use in this transaction.
        "pg_catalog.pg_stat_get_db_stat_reset_time(s.datid)"
    };
    format!("pg_catalog.to_jsonb(s) || {} || pg_catalog.jsonb_build_object('stats_reset',{reset})", sampling_context())
}

fn sampling_context() -> String {
    let observed = iso_micros("pg_catalog.clock_timestamp()");
    format!(
        "pg_catalog.jsonb_build_object('counter_observed_at',{observed},'in_recovery',pg_catalog.pg_is_in_recovery(),'counter_member',(SELECT member FROM counter_owner))"
    )
}

fn retain_context(values: &Value, properties: &mut BTreeMap<String, String>) -> Result<()> {
    if let Some(member) = values.get("counter_member").filter(|v| !v.is_null()) {
        let field = |key: &str| member.get(key).and_then(Value::as_str).ok_or_else(invalid);
        let owner = endpoint(field("address")?, field("port")?, field("system_identifier")?)?;
        properties.insert("counter_member".into(), owner.telemetry_id()?);
    }
    if let Some(at) = values.get("counter_observed_at") {
        properties.insert("counter_observed_at".into(), canonical_time(at.as_str().ok_or_else(invalid)?)?);
    }
    if let Some(role) = values.get("in_recovery") {
        properties.insert("in_recovery".into(), role.as_bool().ok_or_else(invalid)?.to_string());
    }
    Ok(())
}

pub fn decode(row: &impl NativeRow, meta: &Metadata, selection: Selection) -> Result<(String, NativeCounterSet)> {
    let source = text(row, "native_source")?;
    if !sources(meta).contains(&source.as_str()) || !selection.includes(&source) {
        return Err(invalid());
    }
    if source == memory::SOURCE_NAME {
        let counters = memory::decode_values(&text(row, "native_values")?, &meta.started_at)?;
        return Ok((source, counters));
    }
    let values: Value = serde_json::from_str(&text(row, "native_values")?).map_err(|_| invalid())?;
    let database_oid = meta.database_oid.to_string();
    decode_values(
        &source,
        values,
        CounterReadContext {
            database_oid: &database_oid,
            started_at: &meta.started_at,
            block_bytes: meta.block_bytes,
            version: meta.version,
        },
    )
    .map(|set| (source, set))
}

pub struct CounterReadContext<'a> {
    pub database_oid: &'a str,
    pub started_at: &'a str,
    pub block_bytes: u32,
    pub version: u32,
}

pub fn decode_values(source: &str, values: Value, meta: CounterReadContext<'_>) -> Result<NativeCounterSet> {
    let fields = values.as_object().ok_or_else(invalid)?;
    let scope = source_scope(source);
    let reset = values
        .get("stats_reset")
        .and_then(Value::as_str)
        .map(|value| canonical_time(value).map(ResetMarker::At))
        .transpose()?
        .unwrap_or(ResetMarker::Unknown);
    let mut identity = NativeIdentity::new(source).qualified("postmaster_started_at", canonical_time(meta.started_at)?);
    let mut properties = BTreeMap::new();
    if matches!(source, CONFLICTS_SOURCE | SUBSCRIPTIONS_SOURCE) {
        retain_context(&values, &mut properties)?;
    }
    if source == SESSIONS_SOURCE {
        crate::connection_outcomes::record_properties(&mut properties, fields, meta.version)?;
    }
    for name in [
        crate::connection_outcomes::DATABASE,
        "backend_type",
        "object",
        "context",
        "subname",
        "last_archived_wal",
        "last_failed_wal",
        "last_archived_time",
        "last_failed_time",
        "checksum_last_failure",
    ] {
        if let Some(value) = values.get(name).and_then(Value::as_str) {
            properties.insert(name.into(), value.into());
            if matches!(name, "backend_type" | "object" | "context") {
                identity = identity.qualified(name, value);
            }
        }
    }
    if scope == MeasurementScope::Database {
        identity = identity.qualified("dbid", meta.database_oid);
    }
    if source == SUBSCRIPTIONS_SOURCE {
        identity = identity.qualified("subid", json_oid(&values, "subid")?);
    }
    let mut counters = vec![];
    for (name, value) in fields {
        let Some((mut unit, nature)) = spec(source, name) else { continue };
        if matches!(
            name.as_str(),
            "blks_read"
                | "blks_hit"
                | "buffers_checkpoint"
                | "buffers_clean"
                | "buffers_backend"
                | "buffers_alloc"
                | "buffers_written"
        ) {
            unit = CounterUnit::Pages { bytes_per_page: meta.block_bytes };
        }
        if value.is_null() {
            continue;
        }
        let value = if let Some(value) = value.as_u64() {
            MeasurementValue::count(value)
        } else if let Some(value) = value.as_str() {
            MeasurementValue::Integer(culprit_model::Counter::from_native_decimal(value).ok_or_else(invalid)?)
        } else {
            MeasurementValue::Real(
                value.as_f64().filter(|value| value.is_finite() && *value >= 0.0).ok_or_else(invalid)?,
            )
        };
        counters.push(NativeCounterSample {
            key: name.clone(),
            value,
            unit,
            nature,
            scope,
            reset: if nature == CounterNature::Cumulative { reset.clone() } else { ResetMarker::Unknown },
            native_object: source.to_owned(),
            native_name: name.clone(),
            native_instance: None,
            native_type: None,
        });
    }
    let set = NativeCounterSet { ratios: Vec::new(), ratio_gaps: Vec::new(), identity, scope, counters, properties };
    set.is_valid().then_some(set).ok_or_else(invalid)
}

fn spec(source: &str, name: &str) -> Option<(CounterUnit, CounterNature)> {
    use CounterNature::{Cumulative, Gauge};
    use CounterUnit::{Bytes, Count, Milliseconds};
    if matches!(name, "numbackends" | "op_bytes" | "xid_age" | "mxid_age") {
        return Some((if name == "op_bytes" { Bytes } else { Count }, Gauge));
    }
    if matches!(name, "temp_bytes" | "wal_bytes" | "read_bytes" | "write_bytes" | "extend_bytes") {
        return Some((Bytes, Cumulative));
    }
    if matches!(
        name,
        "blk_read_time"
            | "blk_write_time"
            | "session_time"
            | "active_time"
            | "idle_in_transaction_time"
            | "wal_write_time"
            | "wal_sync_time"
            | "read_time"
            | "write_time"
            | "writeback_time"
            | "extend_time"
            | "fsync_time"
            | "sync_time"
            | "checkpoint_write_time"
            | "checkpoint_sync_time"
    ) {
        return Some((Milliseconds, Cumulative));
    }
    let count = match source {
        "pg_database" => false,
        "pg_stat_statements_info" => name == "dealloc",
        CONFLICTS_SOURCE | SUBSCRIPTIONS_SOURCE => PostgresReplicationError::accepts_counter(source, name),
        SESSIONS_SOURCE => matches!(
            name,
            "xact_commit"
                | "xact_rollback"
                | "blks_read"
                | "blks_hit"
                | "tup_returned"
                | "tup_fetched"
                | "tup_inserted"
                | "tup_updated"
                | "tup_deleted"
                | "conflicts"
                | "temp_files"
                | "deadlocks"
                | "checksum_failures"
                | "sessions"
                | "sessions_abandoned"
                | "sessions_fatal"
                | "sessions_killed"
                | "parallel_workers_to_launch"
                | "parallel_workers_launched"
        ),
        ARCHIVER_SOURCE => matches!(name, "archived_count" | "failed_count"),
        "pg_stat_wal" => matches!(name, "wal_records" | "wal_fpi" | "wal_buffers_full" | "wal_write" | "wal_sync"),
        "pg_stat_bgwriter" => matches!(
            name,
            "checkpoints_timed"
                | "checkpoints_req"
                | "buffers_checkpoint"
                | "buffers_clean"
                | "maxwritten_clean"
                | "buffers_backend"
                | "buffers_backend_fsync"
                | "buffers_alloc"
        ),
        "pg_stat_checkpointer" => matches!(
            name,
            "num_timed"
                | "num_requested"
                | "num_done"
                | "restartpoints_timed"
                | "restartpoints_req"
                | "restartpoints_done"
                | "buffers_written"
        ),
        "pg_stat_io" => {
            matches!(name, "reads" | "writes" | "writebacks" | "extends" | "hits" | "evictions" | "reuses" | "fsyncs")
        }
        _ => false,
    };
    count.then_some((Count, Cumulative))
}
