//! The SQL Server worker question can be addressed to a shared resource.
use super::*;

/// Shared worker resources have no database updateability role. Their exact native member/process must
/// match the original shared observation; neither a database name nor a local route establishes this owner.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SharedResourceReadScope {
    pub target: SharedResourceIdentity,
    pub partition: SourcePartition,
}
impl SharedResourceReadScope {
    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        if !shared_worker_context(context) {
            return Err(crate::locate_error!(invalid()));
        }
        let CollectionTarget::Shared(target) = &context.target else { return Err(crate::locate_error!(invalid())) };
        Ok(Self { target: target.clone(), partition: context.partition.clone() })
    }
    pub fn is_valid(&self) -> bool {
        self.target.is_valid()
            && self.target.engine == crate::engine_ids::MSSQL
            && matches!(self.target.kind, SharedResourceKind::Instance | SharedResourceKind::Node)
            && self.partition.is_valid_for(&CollectionTarget::Shared(self.target.clone()))
            && matches!(&self.partition,
                SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } if member == &self.target)
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid() && Self::from_context(context).is_ok_and(|actual| actual == *self)
    }
}

/// These implemented local profiles preserve their actual role on ordinary snapshot originals.
pub fn local_resource_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && (matches!(snapshot.dataset, SnapshotDataset::Cleanup | SnapshotDataset::Mssql(MssqlDataset::TaskSpace))
            || snapshot.dataset.is_mssql_database_catalog())
}
