//! The native declaration owns route, budget, dataset and eligibility for bounded reads.
//! Selector spelling is supplied by the host that registers the read.
use super::{MysqlSnapshotKind, ReadDeclaration, ReadKind};
use crate::capture_dataset::MysqlCaptureDataset;
use culprit_model::{ComponentVersion, Result};
use culprit_protocol::{
    DatasetFields, TelemetryCollection,
    recipes::{BuiltinRecipeSafety, RecipeAdmission, RecipeDescriptor, RecipeSelection},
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
            subjects: self.subjects.to_vec(),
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
    pub fn collection<D: From<MysqlCaptureDataset>>(self) -> TelemetryCollection<DatasetFields<D>> {
        match self.declared().collects {
            TelemetryCollection::Snapshot(dataset) => TelemetryCollection::Snapshot(dataset.map_native(D::from)),
            TelemetryCollection::Activity => TelemetryCollection::Activity,
            TelemetryCollection::DeadlockHistory => TelemetryCollection::DeadlockHistory,
            TelemetryCollection::QueryHistory => TelemetryCollection::QueryHistory,
            TelemetryCollection::ResourceHistory => TelemetryCollection::ResourceHistory,
            TelemetryCollection::Diagnostics => TelemetryCollection::Diagnostics,
            TelemetryCollection::DerivedDiagnosis => TelemetryCollection::DerivedDiagnosis,
            TelemetryCollection::CollectorConnections => TelemetryCollection::CollectorConnections,
        }
    }
}

impl MysqlSnapshotKind {
    pub const fn dataset<D>(self) -> DatasetFields<D> {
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
