//! Preserve the native process and reader identities from PostgreSQL's JSON projection.
use super::{PostgresRecoveryProcess, PostgresRecoveryRelationEdge, PostgresRelationLockMode, PostgresRelationLockTag};
use culprit_model::{NativeActivityIdentity, Result, time::canonical_time};
use culprit_protocol::CollectionStop;

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

pub fn decode_process(raw: &str) -> Result<PostgresRecoveryProcess> {
    let raw: Process = serde_json::from_str(raw).map_err(|_| invalid())?;
    let point = PostgresRecoveryProcess {
        pid: raw.pid,
        started_at: raw.started_at.map(native_generation).transpose()?,
        database_oid: raw.database_oid,
        wait_type: raw.wait_type,
        wait_event: raw.wait_event,
        lock_snapshot_rows: raw.lock_snapshot_rows,
        edges_limited: raw.edges_limited,
        relation_edges: raw
            .relation_edges
            .into_iter()
            .map(|edge| -> Result<_> {
                Ok(PostgresRecoveryRelationEdge {
                    resource: PostgresRelationLockTag {
                        database_oid: edge.database_oid,
                        relation_oid: edge.relation_oid,
                    },
                    requested_mode: PostgresRelationLockMode::from_native(&edge.requested_mode),
                    reader: NativeActivityIdentity {
                        id: edge.reader_pid,
                        generation: native_generation(edge.reader_started_at)?,
                    },
                    reader_single_backend: edge.reader_single_backend,
                    granted_modes: edge
                        .granted_modes
                        .iter()
                        .map(|mode| PostgresRelationLockMode::from_native(mode))
                        .collect(),
                })
            })
            .collect::<Result<Vec<_>>>()?,
    };
    if !point.is_valid() {
        return Err(invalid());
    }
    Ok(point)
}
// Activity's native generation strings are identities. Validate their UTC spelling, without rebinding
// an original six-digit generation to a newly formatted nine-digit identity.
fn native_generation(value: String) -> Result<String> {
    canonical_time(&value)?;
    Ok(value)
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Process {
    pid: String,
    #[serde(deserialize_with = "Option::deserialize")]
    started_at: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    database_oid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    wait_type: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    wait_event: Option<String>,
    lock_snapshot_rows: u32,
    edges_limited: bool,
    relation_edges: Vec<Edge>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Edge {
    database_oid: String,
    relation_oid: String,
    requested_mode: String,
    reader_pid: String,
    reader_started_at: String,
    reader_single_backend: bool,
    granted_modes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn recovery_waits_only_for_a_lock_that_the_read_has_seen() {
        let edge = json!({
            "database_oid": "16384", "relation_oid": "42000", "requested_mode": "AccessExclusiveLock",
            "reader_pid": "42", "reader_started_at": "2026-11-15T08:00:00.000001Z", "reader_single_backend": true,
            "granted_modes": ["AccessShareLock"]
        });
        let decoded = |locks: u32, edges: Vec<Value>| {
            let process = json!({
                "pid": "73", "started_at": "2026-11-14T00:00:01Z", "database_oid": null, "wait_type": "Lock",
                "wait_event": "relation", "lock_snapshot_rows": locks, "edges_limited": false, "relation_edges": edges
            });
            decode_process(&process.to_string())
        };
        assert_eq!(decoded(2, vec![edge.clone()]).unwrap().relation_edges.len(), 1);
        assert!(decoded(0, vec![edge]).is_err());
        assert!(decoded(0, vec![]).is_ok());
    }
}
