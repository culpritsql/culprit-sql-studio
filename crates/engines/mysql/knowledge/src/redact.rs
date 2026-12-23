//! What a shared copy of MySQL's and MariaDB's own facts says.

use culprit_model::redact::{ReplicaStatuses, redact_native_identity, redact_resource_identity};
use culprit_model::resources::ReplicaRole;
use culprit_model::{hide_secrets, message};
use culprit_protocol::redact::FactShareDisposition;

use crate::facts::MysqlFact;
use crate::jobs::ScheduledEventRecord;
use crate::native_failures::error_log::MysqlErrorLogSnapshot;
use crate::reads::sources::SESSION_MEMORY;
use crate::session_memory::SessionMemorySnapshot;

const SESSION_MEMORY_SOURCE: &str = SESSION_MEMORY.name;

pub fn replica_statuses(role: ReplicaRole) -> ReplicaStatuses {
    if role == ReplicaRole::ThisServer {
        ReplicaStatuses { states: &["No", "Connecting"], ..Default::default() }
    } else {
        ReplicaStatuses::default()
    }
}

impl<Row, Read, Focus> MysqlFact<Row, Read, Focus> {
    /// Complete reads are evidence of their own. A shared report keeps them with their receipts.
    pub fn snapshot_disposition(&self) -> FactShareDisposition {
        match self {
            Self::GroupReplication(_)
            | Self::Galera(_)
            | Self::ClusterHealth(_)
            | Self::SessionMemorySnapshot(_)
            | Self::ScheduledEvents { .. }
            | Self::ErrorLog(_) => FactShareDisposition::Keep,
            Self::MysqlErrorLog(_)
            | Self::MysqlScheduledEvent(_)
            | Self::MysqlGroupReplication(_)
            | Self::MariadbGalera(_)
            | Self::SessionMemory(_)
            | Self::CurrentRequestWork(_)
            | Self::MysqlEventsScope { .. }
            | Self::GroupReplicationScope { .. }
            | Self::GaleraScope { .. }
            | Self::MetadataLockContextScope(_) => FactShareDisposition::OutsideSnapshot,
        }
    }

    pub fn redact_for_sharing(&mut self) -> FactShareDisposition
    where
        Row: ScheduledEventRecord,
    {
        match self {
            Self::ScheduledEvents { snapshot, read_complete } if !snapshot.is_valid_read(*read_complete) => {
                return FactShareDisposition::DropAndRecordUnavailable {
                    order: 2,
                    source: crate::jobs::SOURCE,
                    message: message!("view.jobs.invalid"),
                };
            }
            Self::ErrorLog(evidence) => {
                hide_secrets([&mut evidence.source]);
                redact_error_log(evidence);
            }
            Self::SessionMemorySnapshot(evidence) => {
                if !redact_session_memory(evidence) {
                    return FactShareDisposition::DropAndRecordUnavailable {
                        order: 3,
                        source: SESSION_MEMORY_SOURCE,
                        message: message!("view.session_memory.invalid_capture"),
                    };
                }
            }
            // Events keep their names and schedules. The host redacts the two cluster reads with its own capture types.
            Self::ScheduledEvents { .. } | Self::ClusterHealth(_) | Self::GroupReplication(_) | Self::Galera(_) => {}
            // They left the report before (`snapshot_disposition`).
            Self::MysqlErrorLog(_)
            | Self::MysqlScheduledEvent(_)
            | Self::MysqlGroupReplication(_)
            | Self::MariadbGalera(_)
            | Self::SessionMemory(_)
            | Self::CurrentRequestWork(_)
            | Self::MysqlEventsScope { .. }
            | Self::GroupReplicationScope { .. }
            | Self::GaleraScope { .. }
            | Self::MetadataLockContextScope(_) => return FactShareDisposition::OutsideSnapshot,
        }
        FactShareDisposition::Keep
    }
}

fn redact_session_memory(evidence: &mut SessionMemorySnapshot) -> bool {
    // A masked source, server or session key must never repair a mismatched original.
    if !evidence.is_valid() {
        return false;
    }
    hide_secrets([&mut evidence.source]);
    redact_resource_identity(&mut evidence.resource);
    for row in &mut evidence.observations {
        hide_secrets([&mut row.source]);
        redact_native_identity(&mut row.identity);
        if let Some(context) = &mut row.current_context {
            hide_secrets(&mut context.database);
        }
        // The native reader publishes exactly these tracking switches. Future
        // provider extensions must declare which values can leave a snapshot.
        row.native_properties.retain(|name, value| {
            matches!(name.as_str(), "global_instrumentation" | "thread_instrumentation" | "INSTRUMENTED")
                && matches!(value.as_str(), "YES" | "NO")
        });
    }
    evidence.is_valid()
}

pub fn redact_error_log(evidence: &mut MysqlErrorLogSnapshot) {
    evidence.redact_for_sharing();
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource);
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    use super::*;

    #[test]
    fn shared_error_logs_and_session_memory_name_the_server_they_come_from() {
        let resource = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("mysql-cluster-private").qualified("server_uuid", "mysql-host-private"),
            native: NativeIdentity::new("mysql-host-private"),
        };
        let mut error_log = MysqlErrorLogSnapshot::from_observations(
            "mysql-error-log".into(),
            "2026-01-01T00:00:00Z".into(),
            "2026-01-01T00:05:00Z".into(),
            Some(resource.clone()),
            Vec::new(),
        )
        .unwrap();
        let mut session_memory = SessionMemorySnapshot {
            source: "mysql-session-memory".into(),
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:05:00Z".into(),
            resource,
            observations: Vec::new(),
        };
        let named = session_memory.resource.clone();
        redact_error_log(&mut error_log);
        assert!(redact_session_memory(&mut session_memory));
        assert_eq!(error_log.resource.as_ref(), Some(&named));
        assert_eq!(session_memory.resource, named);
    }
}
