//! Native PostgreSQL lineage and the observed server endpoint are distinct from the database used to reach them.
//! Physical replicas share a system identifier; loopback or overlapping networks can make endpoint tuples ambiguous.
//! This is not a proven physical-host UUID. Unix sockets or denied control access produce an explicit error,
//! never a connection-name, role, PID, timeline or start-time fallback.
use super::*;
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind, time::canonical_time};

pub(crate) struct Instance {
    pub identity: SharedResourceIdentity,
    pub observed_at: String,
}

const MIN_SUPPORTED_VERSION: u32 = 100_000;

pub(crate) async fn read<R: QueryRead>(reader: &mut R, version: u32) -> Result<Instance> {
    if version < MIN_SUPPORTED_VERSION {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    let sql = format!(
        "SELECT {FIELDS},{} AS observed_at FROM pg_catalog.pg_control_system()",
        iso("pg_catalog.clock_timestamp()")
    );
    let row = one(reader, &sql).await?;
    let identity = endpoint(&text(&row, "address")?, &text(&row, "port")?, &text(&row, "system_identifier")?)?;
    Ok(Instance { identity, observed_at: canonical_time(&text(&row, "observed_at")?)? })
}

const FIELDS: &str = "pg_catalog.host(pg_catalog.inet_server_addr()) AS address, pg_catalog.inet_server_port()::text AS port, system_identifier::text AS system_identifier";

/// Used only after the native metadata read confirmed both EXECUTE permission and a TCP endpoint.
/// PostgreSQL checks permissions on a function in the FROM clause even under an unselected CASE branch.
pub(super) fn endpoint_json_sql() -> String {
    format!(
        "SELECT pg_catalog.to_jsonb(member) AS member FROM (SELECT {FIELDS} FROM pg_catalog.pg_control_system()) member"
    )
}

pub(super) fn endpoint(address: &str, port: &str, system: &str) -> Result<SharedResourceIdentity> {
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

#[cfg(test)]
mod tests;
