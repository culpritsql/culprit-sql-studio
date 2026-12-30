//! Versioned sender, slot and recovery projections; the provider supplies qualified endpoint and pause access.

use culprit_model::{Result, measurement::CounterUnit, replication::NativeReplicationSample};

pub const SOURCE: &str = "postgres-replication";
pub const MIN_REPLICATION_VERSION: u32 = 100_000;

pub(crate) const PRIMARY: &str = "pg_stat_replication";
pub(crate) const STANDBY: &str = "pg_recovery";

pub mod slot;

pub fn slot_source() -> &'static str {
    crate::retention::read::Kind::Slot.source()
}

/// Every source of the read, on a primary or a standby.
pub(crate) const DECLARED: [&str; 3] = [PRIMARY, STANDBY, SLOT];
const SLOT: &str = crate::retention::read::Kind::Slot.source();

pub fn sources(standby: bool) -> Vec<String> {
    let elsewhere = if standby { PRIMARY } else { STANDBY };
    DECLARED.into_iter().filter(|source| *source != elsewhere).map(str::to_owned).collect()
}

/// Coverage names the measured native view, independently of the capture route.
pub fn owns_view(name: &str) -> bool {
    matches!(name, PRIMARY | STANDBY) || name == slot_source()
}

/// Native field, unit and whether the reader requires an exact integer.
pub const COUNTERS: &[(&str, CounterUnit, bool)] = &[
    ("behind", CounterUnit::Bytes, true),
    ("kept", CounterUnit::Bytes, true),
    ("safe_wal_size", CounterUnit::Bytes, true),
    ("lag_s", CounterUnit::Seconds, false),
    ("write_lag_s", CounterUnit::Seconds, false),
    ("flush_lag_s", CounterUnit::Seconds, false),
    ("inactive_s", CounterUnit::Seconds, false),
    ("since_replay", CounterUnit::Seconds, false),
    ("delay_s", CounterUnit::Seconds, false),
];

/// What a row says about its sender, slot or standby beside the counters.
pub const PROPERTIES: &[&str] = &[
    "kind",
    "name",
    "slot_type",
    "active",
    "database",
    "database_oid",
    "xmin",
    "catalog_xmin",
    "restart_lsn",
    "confirmed_flush_lsn",
    "wal_status",
    "invalidation_reason",
    "failover",
    "synced",
    "backend_start",
    "active_pid",
    "slot_name",
    "backend_xmin",
    "state",
    "sync_state",
    "logical",
    "sent_lsn",
    "write_lsn",
    "flush_lsn",
    "replay_lsn",
    "receive_lsn",
    "receiver",
    "streaming_configured",
    "current_lsn",
    "sync_priority",
    "reply_time",
    "write_lag",
    "flush_lag",
    "replay_lag",
    "plugin",
    "temporary",
    "two_phase",
    "two_phase_at",
    "conflicting",
    "inactive_since",
    "last_replay_commit_at",
    "receive_start_lsn",
    "receive_start_tli",
    "receiver_received_lsn",
    "written_lsn",
    "flushed_lsn",
    "received_tli",
    "last_msg_send_time",
    "last_msg_receipt_time",
    "latest_end_lsn",
    "latest_end_time",
    "replay_paused",
    "replay_pause_requested",
    "replay_pause_state",
    "replay_pause_access",
    "column_availability",
    "server_version_num",
    "read_database_oid",
    "read_standby",
    "observed_at",
    "full_visibility",
];

/// A counter that the server reports below zero is kept under this name, exactly as reported.
pub(crate) fn native_property(counter: &str) -> String {
    format!("{counter}_native")
}

/// Whether `decode` writes a property with this name. A shared copy hides the value of any other.
pub fn known_property(name: &str) -> bool {
    PROPERTIES.contains(&name) || COUNTERS.iter().any(|(counter, ..)| native_property(counter) == name)
}

pub struct ReplicationScanContext {
    pub version: u32,
    pub standby: bool,
    pub database_oid: String,
    pub full_visibility: bool,
    pub replay_pause_access: ReplayPauseAccess,
}

pub fn scan_context_sql() -> String {
    format!(
        "SELECT pg_catalog.pg_is_in_recovery() AS standby,\
         (SELECT oid::text FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) AS database_oid,\
         pg_catalog.current_setting('server_version_num') AS version,\
         (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user)\
             OR pg_catalog.pg_has_role(current_user,'pg_read_all_stats','USAGE') AS full_visibility,{}",
        ReplayPauseAccess::PROJECTION
    )
}

pub fn decode_scan_context(row: &impl culprit_protocol::NativeRow) -> Result<ReplicationScanContext> {
    use crate::row_helpers::{flag_strict, integer, invalid};
    let version = u32::try_from(integer(row, "version")?).map_err(|_| invalid())?;
    if version < MIN_REPLICATION_VERSION {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    let database_oid = integer(row, "database_oid")?;
    let database_oid = u32::try_from(database_oid).ok().filter(|oid| *oid > 0).ok_or_else(invalid)?.to_string();
    Ok(ReplicationScanContext {
        version,
        standby: flag_strict(row, "standby")?,
        database_oid,
        full_visibility: flag_strict(row, "full_visibility")?,
        replay_pause_access: ReplayPauseAccess::from_row(row)?,
    })
}

pub fn validate_scan_context(row: &ReplicationPoint, context: &ReplicationScanContext) -> Result<()> {
    let properties = &row.sample.measurements.properties;
    if properties.get("read_database_oid") != Some(&context.database_oid)
        || properties.get("server_version_num") != Some(&context.version.to_string())
        || properties.get("read_standby").map(String::as_str) != Some(if context.standby { "true" } else { "false" })
    {
        return Err(culprit_protocol::CollectionStop::SourceChanged.error());
    }
    Ok(())
}

/// A logical sender of another database isn't a copy of this one.
pub fn concerns_database(sample: &NativeReplicationSample) -> bool {
    let properties = &sample.measurements.properties;
    !(properties.get("kind").map(String::as_str) == Some("sender")
        && properties.get("logical").map(String::as_str) == Some("true")
        && properties
            .get("database_oid")
            .is_some_and(|sent| properties.get("read_database_oid").is_some_and(|read| read != sent)))
}

fn iso(expression: &str) -> String {
    format!("pg_catalog.to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayPauseAccess {
    pub requested: bool,
    pub state: bool,
}

impl ReplayPauseAccess {
    pub(crate) const ALL: [Self; 4] = [
        Self { requested: false, state: false },
        Self { requested: false, state: true },
        Self { requested: true, state: false },
        Self { requested: true, state: true },
    ];

    pub fn from_row(row: &impl culprit_protocol::NativeRow) -> Result<Self> {
        let flag = |name| match row.value(name).flatten() {
            Some("t" | "true" | "on" | "1") => Ok(true),
            Some("f" | "false" | "off" | "0") => Ok(false),
            _ => Err(culprit_protocol::CollectionStop::InvalidPage.error()),
        };
        Ok(Self { requested: flag("replay_pause_requested_access")?, state: flag("replay_pause_state_access")? })
    }

    // Resolve optional functions by OID: unsupported versions return NULL without binding a missing callable.
    // https://www.postgresql.org/docs/18/functions-info.html#FUNCTIONS-INFO-CATALOG-TABLE
    pub const PROJECTION: &str = "coalesce(pg_catalog.has_function_privilege(current_user,pg_catalog.to_regprocedure('pg_catalog.pg_is_wal_replay_paused()'),'EXECUTE'),false) AS replay_pause_requested_access,\
         coalesce(pg_catalog.has_function_privilege(current_user,pg_catalog.to_regprocedure('pg_catalog.pg_get_wal_replay_pause_state()'),'EXECUTE'),false) AS replay_pause_state_access";

    fn projection(self, version: u32) -> String {
        // PostgreSQL initializes every CASE branch and checks function EXECUTE privileges in ExecInitFunc.
        // A runtime CASE cannot protect a forbidden callable; omit it from the statement altogether.
        // https://github.com/postgres/postgres/blob/REL_18_STABLE/src/backend/executor/execExpr.c
        let requested = if self.requested { "pg_catalog.pg_is_wal_replay_paused()" } else { "NULL::boolean" };
        if version >= 140_000 {
            let state = if self.state { "pg_catalog.pg_get_wal_replay_pause_state()" } else { "NULL::text" };
            format!(
                "'replay_pause_requested',{requested},'replay_pause_state',{state},\
                 'replay_pause_access',pg_catalog.jsonb_build_object('requested',{},'state',{})",
                self.requested, self.state,
            )
        } else {
            format!(
                "'replay_paused',{requested},'replay_pause_state',NULL::text,\
                 'replay_pause_access',pg_catalog.jsonb_build_object('paused',{},'state',NULL::boolean)",
                self.requested,
            )
        }
    }
}

pub fn query(
    version: u32,
    standby: bool,
    database_oid: &str,
    pause_access: ReplayPauseAccess,
    limit: u32,
) -> Result<String> {
    let limit = crate::bounded_rows(limit);
    if version < 100_000 {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    let database = database_oid
        .parse::<u32>()
        .ok()
        .filter(|oid| *oid > 0)
        .ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())?;
    let common = format!(
        "'server_version_num','{version}','read_database_oid','{database}','read_standby',pg_catalog.pg_is_in_recovery(),\
         'observed_at',{},'full_visibility',(SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user) \
             OR pg_catalog.pg_has_role(current_user,'pg_read_all_stats','USAGE')",
        iso("pg_catalog.clock_timestamp()")
    );
    let endpoint = if standby { recovery(version, &common, pause_access) } else { senders(&common) };
    let slots = slots(standby, database, &common);
    // What the server itself follows is one row. A slot that has lost its WAL comes before all others.
    Ok(format!(
        "SELECT * FROM ({endpoint} UNION ALL {slots}) native_replication ORDER BY native_source<>'{STANDBY}',\
         coalesce(native_values::jsonb->>'wal_status','')<>'lost' LIMIT {limit}"
    ))
}

fn senders(common: &str) -> String {
    format!(
        "SELECT 'pg_stat_replication'::text AS native_source,r.pid::text AS native_id,\
         pg_catalog.jsonb_build_object('kind','sender','name',coalesce(nullif(r.application_name,''),r.client_addr::text,r.pid::text),\
         'backend_start',{backend_start},'active_pid',r.pid::text,'slot_name',s.slot_name,'backend_xmin',r.backend_xmin::text,\
         'state',r.state,'sync_state',r.sync_state,'sync_priority',r.sync_priority::text,'database',s.database,'database_oid',s.datoid::text,\
         'logical',s.slot_type='logical','current_lsn',pg_catalog.pg_current_wal_lsn()::text,\
         'sent_lsn',r.sent_lsn::text,'write_lsn',r.write_lsn::text,'flush_lsn',r.flush_lsn::text,'replay_lsn',r.replay_lsn::text,\
         'write_lag',r.write_lag::text,'flush_lag',r.flush_lag::text,'replay_lag',r.replay_lag::text,\
         'write_lag_s',extract(epoch FROM r.write_lag)::text,'flush_lag_s',extract(epoch FROM r.flush_lag)::text,\
         'lag_s',extract(epoch FROM r.replay_lag)::text,'reply_time',{reply_time},\
         'column_availability',pg_catalog.jsonb_build_object('reply_time',pg_catalog.to_jsonb(r)?'reply_time'),\
         'behind',pg_catalog.pg_wal_lsn_diff(pg_catalog.pg_current_wal_lsn(),r.replay_lsn)::text,{common})::text AS native_values \
         FROM pg_catalog.pg_stat_replication r LEFT JOIN pg_catalog.pg_replication_slots s ON s.active_pid=r.pid",
        backend_start = iso("r.backend_start"),
        reply_time = iso("(pg_catalog.to_jsonb(r)->>'reply_time')::timestamptz"),
    )
}

fn slots(standby: bool, database: u32, common: &str) -> String {
    let position = if standby { "pg_catalog.pg_last_wal_replay_lsn()" } else { "pg_catalog.pg_current_wal_lsn()" };
    format!(
        "SELECT 'pg_replication_slots'::text AS native_source,s.slot_name::text AS native_id,\
         pg_catalog.jsonb_build_object('kind','slot','name',s.slot_name,'slot_type',s.slot_type,'active',s.active,\
         'database',s.database,'database_oid',s.datoid::text,'xmin',s.xmin::text,'catalog_xmin',s.catalog_xmin::text,\
         'slot_name',s.slot_name,'active_pid',s.active_pid::text,'backend_start',{backend_start},\
         'restart_lsn',s.restart_lsn::text,'confirmed_flush_lsn',s.confirmed_flush_lsn::text,\
         'plugin',s.plugin,'temporary',s.temporary,\
         'wal_status',pg_catalog.to_jsonb(s)->>'wal_status',\
         'safe_wal_size',pg_catalog.to_jsonb(s)->>'safe_wal_size',\
         'two_phase',pg_catalog.to_jsonb(s)->>'two_phase','two_phase_at',pg_catalog.to_jsonb(s)->>'two_phase_at',\
         'conflicting',pg_catalog.to_jsonb(s)->>'conflicting',\
         'inactive_since',{inactive_since},\
         'inactive_s',extract(epoch FROM pg_catalog.clock_timestamp()-(pg_catalog.to_jsonb(s)->>'inactive_since')::timestamptz)::text,\
         'invalidation_reason',pg_catalog.to_jsonb(s)->>'invalidation_reason',\
         'failover',pg_catalog.to_jsonb(s)->>'failover','synced',pg_catalog.to_jsonb(s)->>'synced',\
         'column_availability',pg_catalog.jsonb_build_object(\
             'wal_status',pg_catalog.to_jsonb(s)?'wal_status','safe_wal_size',pg_catalog.to_jsonb(s)?'safe_wal_size',\
             'two_phase',pg_catalog.to_jsonb(s)?'two_phase','two_phase_at',pg_catalog.to_jsonb(s)?'two_phase_at',\
             'conflicting',pg_catalog.to_jsonb(s)?'conflicting','inactive_since',pg_catalog.to_jsonb(s)?'inactive_since',\
             'invalidation_reason',pg_catalog.to_jsonb(s)?'invalidation_reason',\
             'failover',pg_catalog.to_jsonb(s)?'failover','synced',pg_catalog.to_jsonb(s)?'synced'),\
         'kept',pg_catalog.pg_wal_lsn_diff({position},s.restart_lsn)::text,{common})::text AS native_values \
         FROM pg_catalog.pg_replication_slots s LEFT JOIN pg_catalog.pg_stat_replication r ON r.pid=s.active_pid \
         WHERE s.datoid IS NULL OR s.datoid={database}",
        backend_start = iso("r.backend_start"),
        inactive_since = iso("(pg_catalog.to_jsonb(s)->>'inactive_since')::timestamptz"),
    )
}

fn recovery(version: u32, common: &str, pause_access: ReplayPauseAccess) -> String {
    // PG10-12 report received_lsn (received and flushed); PG13+ expose separate written/flushed locations.
    // https://www.postgresql.org/docs/13/monitoring-stats.html#MONITORING-PG-STAT-WAL-RECEIVER-VIEW
    let locations = if version >= 130_000 {
        "'receiver_received_lsn',NULL::text,'written_lsn',w.written_lsn::text,'flushed_lsn',w.flushed_lsn::text"
    } else {
        "'receiver_received_lsn',w.received_lsn::text,'written_lsn',NULL::text,'flushed_lsn',NULL::text"
    };
    // In PG14+ the older boolean reports a pause request, not necessarily an already paused replay process.
    // https://www.postgresql.org/docs/14/functions-admin.html#FUNCTIONS-RECOVERY-CONTROL
    let pause = pause_access.projection(version);
    format!(
        "SELECT 'pg_recovery'::text AS native_source,'local'::text AS native_id,\
         pg_catalog.jsonb_build_object('kind','standby','name','this server',\
         'receive_lsn',pg_catalog.pg_last_wal_receive_lsn()::text,'replay_lsn',pg_catalog.pg_last_wal_replay_lsn()::text,\
         'last_replay_commit_at',{last_replay},'receiver',w.status,'active_pid',w.pid::text,\
         'receive_start_lsn',w.receive_start_lsn::text,'receive_start_tli',w.receive_start_tli::text,{locations},\
         'received_tli',w.received_tli::text,\
         'last_msg_send_time',{last_send},'last_msg_receipt_time',{last_receipt},\
         'latest_end_lsn',w.latest_end_lsn::text,'latest_end_time',{latest_end},'slot_name',w.slot_name,\
         'column_availability',pg_catalog.jsonb_build_object('receiver_received_lsn',{legacy},'written_lsn',{modern},'flushed_lsn',{modern},'replay_pause_state',{pause_state}),\
         {pause},'streaming_configured',(SELECT setting<>'' FROM pg_catalog.pg_settings WHERE name='primary_conninfo'),\
         'delay_s',(SELECT setting::numeric/1000 FROM pg_catalog.pg_settings WHERE name='recovery_min_apply_delay')::text,\
         'behind',pg_catalog.pg_wal_lsn_diff(pg_catalog.pg_last_wal_receive_lsn(),pg_catalog.pg_last_wal_replay_lsn())::text,\
         'since_replay',extract(epoch FROM pg_catalog.clock_timestamp()-pg_catalog.pg_last_xact_replay_timestamp())::text,{common})::text AS native_values \
         FROM (SELECT 1) local_recovery LEFT JOIN LATERAL \
             (SELECT pid,status,receive_start_lsn,receive_start_tli,{receiver_locations},received_tli,last_msg_send_time,last_msg_receipt_time,latest_end_lsn,latest_end_time,slot_name FROM pg_catalog.pg_stat_wal_receiver LIMIT 1) w ON true",
        last_replay = iso("pg_catalog.pg_last_xact_replay_timestamp()"),
        last_send = iso("w.last_msg_send_time"),
        last_receipt = iso("w.last_msg_receipt_time"),
        latest_end = iso("w.latest_end_time"),
        legacy = version < 130_000,
        modern = version >= 130_000,
        pause_state = version >= 140_000,
        receiver_locations = if version >= 130_000 { "written_lsn,flushed_lsn" } else { "received_lsn" },
    )
}

/// Only a login that sees every session gets this far, so the row says so.
pub(crate) fn selected_recovery(
    version: u32,
    database: u32,
    pause_access: ReplayPauseAccess,
    observed_at: &str,
) -> String {
    let common = format!(
        "'server_version_num','{version}','read_database_oid','{database}','read_standby',pg_catalog.pg_is_in_recovery(),'observed_at',{observed_at},'full_visibility',true",
    );
    recovery(version, &common, pause_access)
}

/// This profile can report the instance-local original acquisition of a database replication read.
pub fn owns_database_replication(engine: &culprit_model::EngineId) -> bool {
    engine == &crate::ID
}

mod gauge;
pub use gauge::PostgresReplicationGauge;
mod trend;
pub use trend::CHANNEL_TREND;

/// Native sender, slot or recovery point returned by the selected statistics relation.
#[derive(Clone, Debug)]
pub struct ReplicationPoint {
    pub source: String,
    pub sample: culprit_model::replication::NativeReplicationSample,
}
#[derive(Clone, Debug)]
pub struct ReplicationRead {
    pub context: culprit_protocol::ObservationReadContext,
    pub sources: Vec<culprit_model::StateSourceCoverage>,
    pub observations: Vec<ReplicationPoint>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_server_reports_its_own_replication_view_and_slot_coverage() {
        let slots = "pg_replication_slots";
        assert_eq!(sources(false), ["pg_stat_replication", slots]);
        assert_eq!(sources(true), ["pg_recovery", slots]);
        for view in ["pg_stat_replication", "pg_recovery", slots] {
            assert!(owns_view(view), "{view}");
        }
        assert!(!owns_view("pg_stat_activity"));
    }
}
