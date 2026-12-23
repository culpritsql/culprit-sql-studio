//! Per-saved-connection installed authority; only the authenticated restoration service can populate it.

use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::plan::digest;
use culprit_native_collector::collector::outbox::IssuedQualification;
use culprit_protocol::RecipePurpose;
use std::sync::{RwLock, RwLockReadGuard};

#[derive(Default)]
pub(crate) struct QualificationBindings {
    entries: RwLock<Vec<IssuedQualification>>,
}

pub(crate) struct QualificationFence<'a>(RwLockReadGuard<'a, Vec<IssuedQualification>>);
impl QualificationBindings {
    pub(crate) fn install(&self, binding: IssuedQualification) -> Result<()> {
        let mut entries = self.entries.write().map_err(|_| invalid())?;
        entries.retain(|entry| {
            entry.connection() != binding.connection() || entry.receipt().recipe_id != binding.receipt().recipe_id
        });
        entries.push(binding);
        Ok(())
    }
    pub(crate) fn replace(&self, entries: Vec<IssuedQualification>) -> Result<()> {
        *self.entries.write().map_err(|_| invalid())? = entries;
        Ok(())
    }
    pub(crate) fn remove(&self, connection: &str, recipe_id: &str) -> Result<()> {
        self.entries
            .write()
            .map_err(|_| invalid())?
            .retain(|entry| entry.connection() != connection || entry.receipt().recipe_id != recipe_id);
        Ok(())
    }
    pub(crate) fn receipts(&self, connection: &str, route: &str) -> Result<Vec<RecipeCostReceipt>> {
        Ok(self
            .entries
            .read()
            .map_err(|_| invalid())?
            .iter()
            .filter(|entry| entry.is_active() && entry.connection() == connection && entry.route_revision() == route)
            .map(|entry| entry.receipt().clone())
            .collect())
    }
    pub(crate) fn profile_binding(
        &self,
        connection: &str,
        route: &str,
        receipt: &RecipeCostReceipt,
    ) -> Result<Option<IssuedQualification>> {
        Ok(self
            .entries
            .read()
            .map_err(|_| invalid())?
            .iter()
            .find(|entry| {
                entry.is_active()
                    && entry.connection() == connection
                    && entry.route_revision() == route
                    && entry.receipt() == receipt
                    && receipt.purpose == RecipePurpose::Baseline
            })
            .cloned())
    }
    pub(crate) fn route_revision(&self, connection: &str, route: &str) -> Result<String> {
        self.fence()?.revision(connection, route)
    }

    pub(crate) fn fence(&self) -> Result<QualificationFence<'_>> {
        self.entries.read().map(QualificationFence).map_err(|_| invalid())
    }
}

impl QualificationFence<'_> {
    pub(crate) fn revision(&self, connection: &str, route: &str) -> Result<String> {
        let mut entries = self
            .0
            .iter()
            .filter(|entry| entry.is_active() && entry.connection() == connection && entry.route_revision() == route)
            .map(|entry| entry.id())
            .collect::<Result<Vec<_>>>()?;
        if entries.is_empty() {
            return Ok(route.into());
        }
        entries.sort();
        serde_json::to_vec(&("qualified-saved-route-v1", route, entries))
            .map(|bytes| digest(&bytes))
            .map_err(|_| invalid())
    }
}
fn invalid() -> culprit_model::error::Error {
    culprit_model::error::Error::invalid(culprit_model::t!("engine.registry.invalid_qualification"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_agent_row_never_touches_qualification_revision() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "shop".into(),
                input: "postgres://reader@fixture.invalid/shop".into(),
                auth: Some(culprit_model::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        workspace.set_agent_access("shop", crate::AgentAccess::Off).unwrap();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = workspace.qualification_bindings.entries.write().unwrap();
            panic!("poison the qualification revision source");
        }));
        assert!(poisoned.is_err());
        let select = |access| access != crate::AgentAccess::Off;
        assert!(workspace.agent_read_if("shop", select).unwrap().is_none());
        assert!(workspace.agent_read_if("missing", select).unwrap().is_none());
        let error = workspace.agent_read_if("shop", |_| true).err().unwrap();
        assert_eq!(error.message, invalid().message);
    }

    #[test]
    fn list_publication_separates_revision_failure_from_a_disputed_store_and_skips_revoked_rows() {
        use crate::agent::AgentRouteReadError;
        use std::sync::Arc;

        let home = tempfile::tempdir().unwrap();
        let workspace =
            Arc::new(crate::Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster())));
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "shop".into(),
                input: "postgres://reader@fixture.invalid/shop".into(),
                auth: Some(culprit_model::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let initial = workspace.agent_connection_snapshot().unwrap();
        let source = initial.read_if("shop", |_| true).unwrap().unwrap();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = workspace.qualification_bindings.entries.write().unwrap();
            panic!("test revision source failure");
        }));
        assert!(poisoned.is_err());
        let visible = |_: &str, grant| grant != crate::AgentAccess::Off;
        let final_snapshot = workspace.agent_connection_snapshot().unwrap();
        assert!(matches!(final_snapshot.visible_grant(&source, visible), Err(AgentRouteReadError::Revision(_))));
        workspace.set_agent_access("shop", crate::AgentAccess::Off).unwrap();
        let final_snapshot = workspace.agent_connection_snapshot().unwrap();
        assert!(final_snapshot.visible_grant(&source, visible).unwrap().is_none());
        std::fs::write(workspace.paths().connections_file(), b"[invalid").unwrap();
        assert!(matches!(source.checked_current_grant(), Err(AgentRouteReadError::Store(_))));
    }
}
