//! Native PostgreSQL metadata, instance lineage and endpoint reads.
use crate::family::iso_micros;
use crate::replication::ReplayPauseAccess;
use crate::row_helpers::{flag_strict, integer, invalid, opt_text, text};
use culprit_model::{
    DatabaseIdentity, Error, ErrorCode, NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind,
    time::canonical_time,
};
use culprit_protocol::NativeRow;
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementCatalog {
    pub schema: String,
    pub columns: BTreeSet<String>,
    pub info: bool,
    pub extension_version: Option<String>,
    pub max_entries: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Metadata {
    pub database: DatabaseIdentity,
    pub database_oid: u32,
    pub version: u32,
    pub started_at: String,
    pub at: String,
    pub block_bytes: u32,
    pub full_visibility: bool,
    pub counter_member_access: bool,
    pub standby: bool,
    pub replay_pause_access: ReplayPauseAccess,
    pub statements: Option<StatementCatalog>,
}

impl Metadata {
    /// The native primary/recovery role is already read on both bounds. This is not session write permission
    /// or proof of a physical member; a primary can still have read-only transactions or restricted users.
    pub fn writable_role(&self) -> bool {
        !self.standby
    }

    pub fn database_oid_string(&self) -> String {
        self.database_oid.to_string()
    }

    pub fn activity_epoch(&self) -> String {
        crate::secondary_recovery::postgres_activity_epoch(
            &self.database_oid.to_string(),
            &self.started_at,
            self.version,
        )
    }

    /// Activity does not depend on extension installation, statement instrumentation or relation block size.
    pub fn same_activity_source(&self, other: &Self) -> bool {
        self.database == other.database
            && self.database_oid == other.database_oid
            && self.version == other.version
            && self.started_at == other.started_at
            && self.standby == other.standby
    }

    pub fn same_source(&self, other: &Self) -> bool {
        self.database == other.database
            && self.database_oid == other.database_oid
            && self.version == other.version
            && self.started_at == other.started_at
            && self.block_bytes == other.block_bytes
            && self.full_visibility == other.full_visibility
            && self.standby == other.standby
            && self.statements == other.statements
    }

    pub fn same_replication_source(&self, other: &Self) -> bool {
        self.same_source(other) && (!self.standby || self.replay_pause_access == other.replay_pause_access)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataCatalogs {
    Activity,
    Statements,
    Operational,
}

pub fn metadata_sql(catalogs: MetadataCatalogs) -> String {
    let counter_member_access = match catalogs {
        MetadataCatalogs::Operational => {
            "COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure('pg_catalog.pg_control_system()'), 'EXECUTE'), false) AND pg_catalog.inet_server_addr() IS NOT NULL"
        }
        _ => "false",
    };
    let statement_catalog = if !matches!(catalogs, MetadataCatalogs::Activity) {
        r#"pg_catalog.current_setting('pg_stat_statements.max', true) AS pgss_max_entries,
      (SELECT e.extversion FROM pg_catalog.pg_extension e WHERE e.extname='pg_stat_statements') AS pgss_version,
      (SELECT n.nspname FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pg_stat_statements') AS pgss_schema,
      (SELECT pg_catalog.array_to_json(pg_catalog.array_agg(a.attname ORDER BY a.attnum))::text
         FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace
         JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid AND c.relname='pg_stat_statements'
         JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
        WHERE e.extname='pg_stat_statements') AS pgss_columns,
      EXISTS (SELECT 1 FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_class c ON c.relnamespace=e.extnamespace
        JOIN pg_catalog.pg_depend d ON d.classid='pg_catalog.pg_class'::regclass AND d.objid=c.oid AND d.refclassid='pg_catalog.pg_extension'::regclass AND d.refobjid=e.oid AND d.deptype='e'
        WHERE e.extname='pg_stat_statements' AND c.relname='pg_stat_statements_info') AS pgss_info"#
    } else {
        "NULL::text AS pgss_schema,NULL::text AS pgss_columns,false AS pgss_info,NULL::text AS pgss_version,NULL::text AS pgss_max_entries"
    };
    format!(
        "SELECT pg_catalog.version() AS build, d.oid::text AS database_oid, d.datname AS database,
      pg_catalog.current_setting('server_version_num') AS version,
      pg_catalog.current_setting('block_size') AS block_bytes, pg_catalog.pg_is_in_recovery() AS standby, {} AS started_at, {} AS observed_at,
      {counter_member_access} AS counter_member_access,
      (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user)
        OR pg_catalog.pg_has_role(current_user, 'pg_read_all_stats', 'USAGE') AS full_visibility,
      {statement_catalog},{}
      FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()",
        iso_micros("pg_catalog.pg_postmaster_start_time()"),
        iso_micros("pg_catalog.clock_timestamp()"),
        ReplayPauseAccess::PROJECTION
    )
}

pub fn decode_metadata(row: &impl NativeRow, host: &str, port: u16) -> Result<Metadata> {
    crate::probe::ensure_postgres(&text(row, "build")?)?;
    let database = DatabaseIdentity::server(culprit_postgres_portable::ID, &text(row, "database")?, host, port, None);
    let statements = match (opt_text(row, "pgss_schema"), opt_text(row, "pgss_columns")) {
        (Some(schema), Some(columns)) => Some(StatementCatalog {
            schema,
            columns: serde_json::from_str(&columns).map_err(|_| invalid())?,
            info: flag_strict(row, "pgss_info")?,
            extension_version: opt_text(row, "pgss_version"),
            max_entries: opt_text(row, "pgss_max_entries")
                .map(|value| value.parse().map_err(|_| invalid()))
                .transpose()?,
        }),
        (None, None) => None,
        _ => return Err(invalid()),
    };
    let block_bytes = u32::try_from(integer(row, "block_bytes")?).map_err(|_| invalid())?;
    if block_bytes == 0 {
        return Err(invalid());
    }
    Ok(Metadata {
        database,
        database_oid: u32::try_from(integer(row, "database_oid")?).ok().filter(|oid| *oid > 0).ok_or_else(invalid)?,
        version: u32::try_from(integer(row, "version")?).map_err(|_| invalid())?,
        started_at: text(row, "started_at")?,
        at: text(row, "observed_at")?,
        block_bytes,
        full_visibility: flag_strict(row, "full_visibility")?,
        counter_member_access: row.value("counter_member_access").is_some()
            && flag_strict(row, "counter_member_access")?,
        standby: flag_strict(row, "standby")?,
        replay_pause_access: ReplayPauseAccess::from_row(row)?,
        statements,
    })
}

pub struct Instance {
    pub identity: SharedResourceIdentity,
    pub observed_at: String,
}

pub const MIN_INSTANCE_VERSION: u32 = 100_000;

const ENDPOINT_FIELDS: &str = "pg_catalog.host(pg_catalog.inet_server_addr()) AS address, pg_catalog.inet_server_port()::text AS port, system_identifier::text AS system_identifier";

pub fn instance_sql(version: u32) -> Result<String> {
    if version < MIN_INSTANCE_VERSION {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    Ok(format!(
        "SELECT {ENDPOINT_FIELDS},{} AS observed_at FROM pg_catalog.pg_control_system()",
        iso_micros("pg_catalog.clock_timestamp()")
    ))
}

/// Used only after the native metadata read confirmed both EXECUTE permission and a TCP endpoint.
/// PostgreSQL checks permissions on a function in the FROM clause even under an unselected CASE branch.
pub fn endpoint_json_sql() -> String {
    format!(
        "SELECT pg_catalog.to_jsonb(member) AS member FROM (SELECT {ENDPOINT_FIELDS} FROM pg_catalog.pg_control_system()) member"
    )
}

pub fn endpoint(address: &str, port: &str, system: &str) -> Result<SharedResourceIdentity> {
    let address = address.parse::<std::net::IpAddr>().map_err(|_| invalid())?.to_string();
    let port = port.parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(invalid)?;
    // The control file's signed bigint preserves the native identifier's bits.
    let system = system.parse::<i64>().ok().filter(|id| *id != 0).ok_or_else(invalid)?;
    let identity = SharedResourceIdentity {
        engine: culprit_postgres_portable::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new(system.to_string()).qualified("kind", "postgres-system-identifier"),
        native: NativeIdentity::new(address).qualified("port", port.to_string()),
    };
    if !identity.is_valid() {
        return Err(invalid());
    }
    Ok(identity)
}

pub fn decode_instance(row: &impl NativeRow) -> Result<Instance> {
    let identity = endpoint(&text(row, "address")?, &text(row, "port")?, &text(row, "system_identifier")?)?;
    Ok(Instance { identity, observed_at: canonical_time(&text(row, "observed_at")?)? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Row(BTreeMap<&'static str, Option<&'static str>>);

    impl NativeRow for Row {
        fn value(&self, column: &str) -> Option<Option<&str>> {
            self.0.get(column).copied()
        }
    }

    fn metadata_row(build: &'static str) -> Row {
        Row(BTreeMap::from([
            ("build", Some(build)),
            ("database_oid", Some("16384")),
            ("database", Some("application")),
            ("version", Some("180006")),
            ("block_bytes", Some("8192")),
            ("standby", Some("f")),
            ("started_at", Some("2026-11-13T05:00:00Z")),
            ("observed_at", Some("2026-11-13T06:00:00Z")),
            ("full_visibility", Some("t")),
            ("counter_member_access", Some("f")),
            ("pgss_schema", None),
            ("pgss_columns", None),
            ("pgss_info", Some("f")),
            ("replay_pause_requested_access", Some("f")),
            ("replay_pause_state_access", Some("f")),
        ]))
    }

    #[test]
    fn decode_metadata_reads_postgres_metadata_row() {
        let ok =
            decode_metadata(&metadata_row("PostgreSQL 18.6 on aarch64-unknown-linux-gnu"), "fixture.invalid", 5432)
                .unwrap();
        assert_eq!(ok.database_oid, 16384);
    }

    #[test]
    fn postgres_decode_metadata_refuses_yugabyte_build_banner() {
        let error = decode_metadata(
            &metadata_row("PostgreSQL 15.2-YB-2.20.1.0-b0 on x86_64-pc-linux-gnu"),
            "fixture.invalid",
            5432,
        )
        .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, culprit_model::t!("provider.postgres.error.yugabyte"));
        assert_eq!(error.hint.as_deref(), Some(culprit_model::t!("provider.postgres.error.yugabyte_hint").as_str()));
    }
}
