//! Native capture populations carried by the host's snapshot dataset tag.
use crate::facts::MysqlFact;
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{
    CollectionStop, CollectionSubject, RetainedPointFamily, TelemetryStream,
    own_datasets::{OwnDatasets, ReadHeader},
    source_observation::CollectionSource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native acquisition identities, available before a provider has read its first row.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(rename = "MysqlDataset")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlCaptureDataset {
    GroupReplication,
    RuntimeDistributions,
    Galera,
    SessionMemory,
    /// What a server logged about one member of its group.
    GroupMemberLog,
    /// Which logins have changed rows on a replica itself.
    ReplicaWriters,
    /// Whose changes a group or a cluster gave up.
    ConflictLosers,
    /// The groups of workers of a MariaDB server.
    ThreadPool,
}

impl<Row, Read, Focus> OwnDatasets for MysqlFact<Row, Read, Focus> {
    fn streams(_: MysqlCaptureDataset) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }

    fn validate_plain_subject(dataset: MysqlCaptureDataset, subject: &CollectionSubject) -> Result<()> {
        match dataset {
            MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication | MysqlCaptureDataset::ThreadPool
                if !matches!(subject, CollectionSubject::Shared { resource }
                    if resource.kind == SharedResourceKind::Instance) =>
            {
                Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            }
            MysqlCaptureDataset::GroupMemberLog
            | MysqlCaptureDataset::ReplicaWriters
            | MysqlCaptureDataset::ConflictLosers => {
                Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            }
            _ => Ok(()),
        }
    }

    /// Each is asked about one incident, and says nothing without it.
    fn permits_plain_capture(dataset: MysqlCaptureDataset) -> bool {
        !matches!(
            dataset,
            MysqlCaptureDataset::GroupMemberLog
                | MysqlCaptureDataset::ReplicaWriters
                | MysqlCaptureDataset::ConflictLosers
        )
    }

    fn retained_point_family(dataset: MysqlCaptureDataset) -> Option<RetainedPointFamily> {
        match dataset {
            MysqlCaptureDataset::GroupReplication | MysqlCaptureDataset::Galera => {
                Some(RetainedPointFamily::ReplicationGroup)
            }
            MysqlCaptureDataset::RuntimeDistributions
            | MysqlCaptureDataset::SessionMemory
            | MysqlCaptureDataset::ThreadPool
            | MysqlCaptureDataset::ReplicaWriters
            | MysqlCaptureDataset::ConflictLosers
            | MysqlCaptureDataset::GroupMemberLog => None,
        }
    }

    fn repeats_every(dataset: MysqlCaptureDataset) -> Option<u32> {
        match dataset {
            // A node without its cluster and a group of workers that stands still stop everybody's work at once.
            MysqlCaptureDataset::Galera | MysqlCaptureDataset::ThreadPool => Some(60),
            MysqlCaptureDataset::GroupReplication
            | MysqlCaptureDataset::RuntimeDistributions
            | MysqlCaptureDataset::SessionMemory
            | MysqlCaptureDataset::ReplicaWriters
            | MysqlCaptureDataset::ConflictLosers
            | MysqlCaptureDataset::GroupMemberLog => None,
        }
    }

    fn admits_incident_original(dataset: MysqlCaptureDataset) -> bool {
        matches!(
            dataset,
            MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication | MysqlCaptureDataset::ThreadPool
        )
    }

    fn names_spilled_statements(_: MysqlCaptureDataset) -> bool {
        false
    }

    fn holds_cached_statements(_: MysqlCaptureDataset) -> bool {
        false
    }

    /// Reads of a group or a cluster record which member answered, and an answer records its question. One that recorded
    /// nothing has no place.
    fn place_fits<Host: From<MysqlCaptureDataset> + PartialEq>(
        dataset: MysqlCaptureDataset,
        _: &impl CollectionSource,
        read: ReadHeader<'_, Host>,
    ) -> Option<bool> {
        match dataset {
            MysqlCaptureDataset::GroupReplication | MysqlCaptureDataset::Galera => Some(false),
            MysqlCaptureDataset::GroupMemberLog
            | MysqlCaptureDataset::ReplicaWriters
            | MysqlCaptureDataset::ConflictLosers => read.is_bare.then_some(false),
            MysqlCaptureDataset::RuntimeDistributions
            | MysqlCaptureDataset::SessionMemory
            | MysqlCaptureDataset::ThreadPool => None,
        }
    }
}
