//! MySQL and MariaDB keyless redaction and sensitive-identity traversal for engine-owned telemetry facts.

use culprit_model::redact::{
    redact_native_identity, redact_resource_identity, visit_native_identity, visit_resource_identity,
};
use culprit_model::{SensitiveKind, StampLookup, message};
use culprit_protocol::redact::{FactShareDisposition, WithholdRecordedRead};

use crate::facts::MysqlFact;
use crate::jobs::ScheduledEventRecord;
use crate::native_failures::error_log::MysqlErrorLogSnapshot;
use crate::session_memory::SessionMemorySnapshot;

pub fn public_evidence_issues(source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
    match source {
        crate::jobs::SOURCE => &[
            culprit_model::catalog_key!("view.jobs.invalid"),
            culprit_model::catalog_key!("view.mysql_events.sharing_withheld"),
        ],
        _ => &[],
    }
}

impl<Row, Receipt, Focus> MysqlFact<Row, Receipt, Focus> {
    pub fn withdraw_for_sharing(&mut self) -> FactShareDisposition
    where
        Receipt: WithholdRecordedRead,
    {
        match self {
            Self::GroupReplication(read) => {
                read.withhold_for_sharing(message!("view.group_replication.sharing_withheld"))
            }
            Self::Galera(read) => read.withhold_for_sharing(message!("view.galera.sharing_withheld")),
            Self::ClusterHealth(_)
            | Self::SessionMemorySnapshot(_)
            | Self::ScheduledEvents { .. }
            | Self::ErrorLog(_) => {}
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

    pub fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        match self {
            Self::ErrorLog(evidence) => visit_error_log(evidence, visit),
            Self::SessionMemorySnapshot(evidence) => visit_session_memory(evidence, visit),
            _ => {}
        }
    }

    pub fn redact_for_sharing(
        &mut self,
        lookup: &StampLookup<'_>,
        mut source_label: impl FnMut(&str) -> String,
    ) -> FactShareDisposition
    where
        Row: ScheduledEventRecord,
    {
        match self {
            Self::ScheduledEvents { snapshot, read_complete } => {
                let message = if snapshot.is_valid_read(*read_complete) {
                    message!("view.mysql_events.sharing_withheld")
                } else {
                    message!("view.jobs.invalid")
                };
                return FactShareDisposition::DropAndRecordUnavailable {
                    order: 2,
                    source: crate::jobs::SOURCE,
                    message,
                };
            }
            Self::ErrorLog(evidence) => {
                evidence.source = source_label(&evidence.source);
                redact_error_log(evidence, lookup);
            }
            Self::SessionMemorySnapshot(evidence) => {
                evidence.source = source_label(&evidence.source);
                for row in &mut evidence.observations {
                    row.source = source_label(&row.source);
                }
                redact_session_memory(evidence, lookup);
            }
            _ => {}
        }
        FactShareDisposition::Keep
    }
}

pub fn redact_session_memory(evidence: &mut SessionMemorySnapshot, lookup: &StampLookup<'_>) {
    redact_resource_identity(&mut evidence.resource, lookup);
    for row in &mut evidence.observations {
        redact_native_identity(&mut row.identity, lookup);
        if let Some(context) = &mut row.current_context {
            culprit_model::redact::redact_database_name(&mut context.database, lookup);
        }
        // The native reader publishes exactly these tracking switches. Future
        // provider extensions must declare which values can leave a snapshot.
        row.native_properties.retain(|name, value| {
            matches!(name.as_str(), "global_instrumentation" | "thread_instrumentation" | "INSTRUMENTED")
                && matches!(value.as_str(), "YES" | "NO")
        });
    }
}

pub fn visit_session_memory(evidence: &SessionMemorySnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &evidence.source);
    visit_resource_identity(&evidence.resource, visit);
    for row in &evidence.observations {
        visit(SensitiveKind::SourceName, &row.source);
        visit_native_identity(&row.identity, visit);
        if let Some(context) = &row.current_context {
            culprit_model::redact::visit_database_name(context.database.as_deref(), visit);
        }
    }
}

pub fn redact_error_log(evidence: &mut MysqlErrorLogSnapshot, lookup: &StampLookup<'_>) {
    evidence.redact_for_sharing();
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource, lookup);
    }
}

pub fn visit_error_log(evidence: &MysqlErrorLogSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &evidence.source);
    if let Some(resource) = &evidence.resource {
        visit_resource_identity(resource, visit);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use culprit_model::{NativeIdentity, RedactionStamps, RedactionToken, SharedResourceIdentity, SharedResourceKind};

    use super::*;

    fn stamps_for(visit_fn: impl FnOnce(&mut dyn FnMut(SensitiveKind, &str))) -> RedactionStamps {
        let mut entries = BTreeMap::new();
        let mut next = 0u64;
        visit_fn(&mut |kind, raw| {
            entries.entry((kind, raw.to_owned())).or_insert_with(|| {
                next += 1;
                RedactionToken::parse(&format!("redacted-{next:064x}")).unwrap()
            });
        });
        RedactionStamps::from_entries(entries)
    }

    #[test]
    fn error_log_and_session_memory_visit_and_redact_identities() {
        let resource = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("mysql-cluster-private"),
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
        let stamps = stamps_for(|visit| {
            visit_error_log(&error_log, visit);
            visit_session_memory(&session_memory, visit);
        });
        redact_error_log(&mut error_log, &stamps.lookup());
        redact_session_memory(&mut session_memory, &stamps.lookup());
        assert_eq!(error_log.resource.as_ref(), Some(&session_memory.resource));
        let wire = format!(
            "{} {}",
            serde_json::to_string(&error_log).unwrap(),
            serde_json::to_string(&session_memory).unwrap()
        );
        assert!(!wire.contains("mysql-cluster-private"));
        assert!(!wire.contains("mysql-host-private"));
    }
}
