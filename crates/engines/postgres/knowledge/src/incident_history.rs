//! Capture authority and presentation for retained PostgreSQL incidents.
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

use crate::paged_capture::PageRead;
use culprit_model::{MeasurementScope, SharedResourceKind};
use culprit_protocol::{CollectionTarget, SourcePartition, own_incidents::IncidentFamily};

pub mod counter_events;

#[derive(
    serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners,
)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PostgresIncidentFamily {
    #[serde(rename = "postgres-database")]
    Database,
    #[serde(rename = "postgres-sequences")]
    Sequences,
    #[serde(rename = "postgres-cleanup")]
    Cleanup,
    #[serde(rename = "postgres-archiver")]
    Archiver,
    #[serde(rename = "postgres-slots")]
    Slots,
    #[serde(rename = "timescale-jobs")]
    TimescaleJobs,
}

impl IncidentFamily for PostgresIncidentFamily {
    fn measurement(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> Option<MeasurementScope> {
        let read = match self {
            Self::Database => PageRead::Operational,
            Self::Sequences => PageRead::Sequences,
            Self::Cleanup => PageRead::Cleanup,
            Self::Archiver => PageRead::InstanceOperational,
            Self::Slots => PageRead::Replication,
            Self::TimescaleJobs => return timescale_measurement(target, partition, source),
        };
        read.incident_measurement(target, partition, source)
    }
}

impl PageRead {
    /// A slot is a server measurement acquired through a database route.
    /// The archiver is available only through the exact shared instance.
    pub fn incident_measurement(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> Option<MeasurementScope> {
        if source != self.name() || target.engine() != crate::ID {
            return None;
        }
        match (self, target) {
            (Self::Cleanup | Self::Sequences | Self::Operational, CollectionTarget::Database(_))
                if *partition == SourcePartition::Target =>
            {
                Some(MeasurementScope::Database)
            }
            (Self::Replication, CollectionTarget::Database(_))
            | (Self::InstanceOperational, CollectionTarget::Shared(_)) => {
                partition.diagnostic_member(target, |kind| kind == SharedResourceKind::Instance).ok()?;
                Some(MeasurementScope::Server)
            }
            _ => None,
        }
    }
}

pub fn timescale_measurement(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
) -> Option<MeasurementScope> {
    (source == crate::timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE
        && target.database().is_some_and(|db| db.engine == crate::ID)
        && *partition == SourcePartition::Target)
        .then_some(MeasurementScope::Database)
}

pub fn transaction_metadata_prerequisite() -> [Message; 2] {
    [
        message!("view.transaction_metadata.continuation.question"),
        message!("view.transaction_metadata.continuation.limit"),
    ]
}

pub fn transaction_metadata(overflowed: Option<u32>) -> Vec<Message> {
    let Some(count) = overflowed else {
        return vec![message!("view.transaction_metadata.limit.unavailable")];
    };
    vec![message!("view.transaction_metadata.answer", count = count), message!("view.transaction_metadata.limit.cause")]
}

pub fn sequence_capacity_title(name: &str, remaining_steps: Option<std::num::NonZeroU16>) -> Message {
    match remaining_steps {
        None => message!("incident.native.sequence.boundary", name = name),
        Some(steps) => message!(
            "incident.native.sequence.near_boundary",
            name = name,
            n = steps.get(),
            count = MessageValue::Digits(steps.to_string())
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity};

    #[test]
    fn database_replication_and_shared_archiver_require_their_exact_member() {
        let database = DatabaseIdentity::server(crate::ID, "shop", "example.invalid", 5432, None).into();
        let server = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("deployment"),
            native: NativeIdentity::new("member"),
        };
        let shared = CollectionTarget::Shared(server.clone());
        let local = SourcePartition::InstanceLocal { member: Some(server), epoch: Some("start".into()) };
        for (read, target, wrong) in
            [(PageRead::Replication, &database, &shared), (PageRead::InstanceOperational, &shared, &database)]
        {
            assert_eq!(read.incident_measurement(target, &local, read.name()), Some(MeasurementScope::Server));
            assert_eq!(read.incident_measurement(wrong, &local, read.name()), None);
            assert_eq!(read.incident_measurement(target, &SourcePartition::Target, read.name()), None);
            assert_eq!(read.incident_measurement(target, &local, "other"), None);
        }
        let current = PageRead::Operational;
        assert_eq!(current.incident_measurement(&database, &local, current.name()), None);
        assert_eq!(
            current.incident_measurement(&database, &SourcePartition::Target, current.name()),
            Some(MeasurementScope::Database)
        );
    }
}
