//! Public native catalog fields attached to the selected table or index after owner admission.

pub use culprit_core::engines::own_catalog::{
    OwnIndexCatalogJson, OwnTableCatalogJson, project_index_json, project_table_json,
};
use culprit_core::{IndexStat, SnapshotDraft, TableStat};
use culprit_model::{Engine, Result, disclosure::SqlDisclosure};
use serde_json::Value;

pub struct NativeCatalog<'a> {
    snapshot: &'a SnapshotDraft,
    owner: Engine,
}

impl<'a> NativeCatalog<'a> {
    pub fn from_snapshot(snapshot: &'a SnapshotDraft, owner: Engine) -> Option<Self> {
        (snapshot.server.engine == owner.id()).then_some(Self { snapshot, owner })
    }

    pub fn columnstore_configuration(&self, index: &IndexStat) -> Option<Value> {
        project_index_json(self.snapshot, self.owner, index, SqlDisclosure::redacted(self.owner))
            .ok()
            .and_then(|json| json.columnstore_configuration)
    }

    pub fn table_configuration(&self, table: &TableStat) -> Option<Value> {
        project_table_json(self.snapshot, self.owner, table, SqlDisclosure::redacted(self.owner))
            .ok()
            .and_then(|json| json.storage_configuration)
    }

    pub fn change_data_capture(&self, table: &TableStat) -> Option<Value> {
        project_table_json(self.snapshot, self.owner, table, SqlDisclosure::redacted(self.owner))
            .ok()
            .and_then(|json| json.change_data_capture)
    }
}

fn builtin_owner_for(snapshot: &SnapshotDraft, policy: SqlDisclosure) -> Option<Engine> {
    if &snapshot.server.engine != policy.owner() {
        return None;
    }
    culprit_portable_roster::builtin_roster().resolve(policy.owner()).ok()
}

pub fn index_configuration(
    snapshot: &SnapshotDraft,
    selected: &IndexStat,
    policy: SqlDisclosure,
) -> Result<Option<Value>> {
    let Some(owner) = builtin_owner_for(snapshot, policy) else {
        return Ok(None);
    };
    Ok(project_index_json(snapshot, owner, selected, policy)?.persisted_configuration)
}

pub fn heap_configuration(snapshot: &SnapshotDraft, heap: &TableStat, policy: SqlDisclosure) -> Result<Option<Value>> {
    let Some(owner) = builtin_owner_for(snapshot, policy) else {
        return Ok(None);
    };
    Ok(project_table_json(snapshot, owner, heap, policy)?.heap_configuration)
}

pub fn table_full_text(snapshot: &SnapshotDraft, selected: &TableStat, policy: SqlDisclosure) -> Result<Option<Value>> {
    let Some(owner) = builtin_owner_for(snapshot, policy) else {
        return Ok(None);
    };
    Ok(project_table_json(snapshot, owner, selected, policy)?.full_text)
}

pub fn table_temporal(snapshot: &SnapshotDraft, selected: &TableStat, policy: SqlDisclosure) -> Result<Option<Value>> {
    let Some(owner) = builtin_owner_for(snapshot, policy) else {
        return Ok(None);
    };
    Ok(project_table_json(snapshot, owner, selected, policy)?.temporal_configuration)
}
