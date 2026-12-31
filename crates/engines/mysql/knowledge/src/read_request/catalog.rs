//! The native declaration owns route, budget, dataset and eligibility for bounded reads.
//! Selector spelling is supplied by the host that registers the read.
use super::{InstanceRead, MysqlSnapshotKind, ReadDeclaration, ReadKind};
use crate::capture_dataset::MysqlCaptureDataset;
use culprit_model::{ComponentVersion, Result, SharedResourceKind};
use culprit_protocol::{
    DatasetFields, TelemetryCollection,
    recipes::{BuiltinRecipeSafety, RecipeAdmission, RecipeDescriptor, RecipeSelection, RecipeSubject},
};

const SAFETY_POLICY_VERSION: u32 = 2;

impl ReadDeclaration {
    pub fn descriptor<S: RecipeSelection>(
        &self,
        bind: impl FnOnce(ReadKind) -> S,
        component: &ComponentVersion,
        fingerprint: impl FnOnce(&Self) -> Result<String>,
    ) -> RecipeDescriptor<S, S::Scope, S::Work> {
        let mut recipe = RecipeDescriptor {
            id: self.id.into(),
            version: self.version,
            late_by_seconds: 0,
            purpose: self.purpose,
            selector: bind(self.kind),
            subjects: vec![self.kind.subject()],
            budget: self.budget(),
            admission: RecipeAdmission::Unqualified,
            keeps_seconds: None,
            uses: None,
        };
        if self.is_guarded()
            && let Ok(digest) = fingerprint(self)
            && culprit_model::valid_digest(&digest)
        {
            let policy = BuiltinRecipeSafety::for_recipe(
                &recipe,
                format!("{}.native-safety", self.id),
                SAFETY_POLICY_VERSION,
                component.clone(),
                digest,
            );
            recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(policy));
        }
        recipe
    }
}

impl ReadKind {
    pub fn subject(self) -> RecipeSubject {
        match self {
            Self::Instance(_) | Self::GroupMemberLog | Self::ConflictLosers => {
                RecipeSubject::Shared(SharedResourceKind::Instance)
            }
            Self::Activity
            | Self::Blocking
            | Self::MetadataLocks
            | Self::DeadlockHistory
            | Self::CurrentRequestWork
            | Self::RuntimeDistributions
            | Self::ReplicaWriters
            | Self::Jobs
            | Self::Snapshot(_) => RecipeSubject::Database,
        }
    }

    pub fn collection<D: From<MysqlCaptureDataset>>(self) -> TelemetryCollection<DatasetFields<D>> {
        match self {
            Self::Activity | Self::Blocking | Self::MetadataLocks => TelemetryCollection::Activity,
            Self::DeadlockHistory => TelemetryCollection::DeadlockHistory,
            Self::CurrentRequestWork => TelemetryCollection::Snapshot(DatasetFields::CurrentRequestWork),
            Self::RuntimeDistributions => {
                TelemetryCollection::Snapshot(DatasetFields::Native(MysqlCaptureDataset::RuntimeDistributions.into()))
            }
            Self::Jobs => TelemetryCollection::Snapshot(DatasetFields::Jobs),
            Self::Instance(read) => TelemetryCollection::Snapshot(read.dataset()),
            Self::GroupMemberLog => {
                TelemetryCollection::Snapshot(DatasetFields::Native(MysqlCaptureDataset::GroupMemberLog.into()))
            }
            Self::ConflictLosers => {
                TelemetryCollection::Snapshot(DatasetFields::Native(MysqlCaptureDataset::ConflictLosers.into()))
            }
            Self::ReplicaWriters => {
                TelemetryCollection::Snapshot(DatasetFields::Native(MysqlCaptureDataset::ReplicaWriters.into()))
            }
            Self::Snapshot(kind) => TelemetryCollection::Snapshot(kind.dataset()),
        }
    }
}
impl InstanceRead {
    pub fn dataset<D: From<MysqlCaptureDataset>>(self) -> DatasetFields<D> {
        match self {
            Self::NativeFailures => DatasetFields::NativeFailures,
            Self::SessionMemory => DatasetFields::Native(MysqlCaptureDataset::SessionMemory.into()),
            Self::GroupReplication => DatasetFields::Native(MysqlCaptureDataset::GroupReplication.into()),
            Self::Galera => DatasetFields::Native(MysqlCaptureDataset::Galera.into()),
            Self::ThreadPool => DatasetFields::Native(MysqlCaptureDataset::ThreadPool.into()),
        }
    }
}
impl MysqlSnapshotKind {
    pub fn dataset<D>(self) -> DatasetFields<D> {
        use crate::catalog::Kind;
        match self {
            Self::Settings => DatasetFields::Settings,
            Self::StatementCounters => DatasetFields::StatementCounters,
            Self::StatementDefinitions => DatasetFields::StatementDefinitions,
            Self::Replication => DatasetFields::Replication,
            Self::Cleanup => DatasetFields::Cleanup,
            Self::Operational => DatasetFields::Operational,
            Self::Catalog(kind) => match kind {
                Kind::Tables => DatasetFields::Tables,
                Kind::Indexes => DatasetFields::Indexes,
                Kind::Columns => DatasetFields::Columns,
                Kind::ForeignKeys => DatasetFields::ForeignKeys,
                Kind::Checks => DatasetFields::CheckConstraints,
                Kind::Objects => DatasetFields::Objects,
                Kind::Triggers => DatasetFields::Triggers,
                Kind::Partitions => DatasetFields::Partitions,
                Kind::Statistics | Kind::Histograms => DatasetFields::Statistics,
                Kind::Sequences => DatasetFields::Sequences,
            },
        }
    }
}
