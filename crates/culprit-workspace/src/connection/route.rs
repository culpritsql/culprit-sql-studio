//! Captured metadata owns the saved identity and the independent native qualification fence.

use super::*;
use culprit_model::error::{Error, Result};

#[derive(Clone)]
pub(crate) struct SavedRoute {
    pub name: String,
    pub stored: StoredConnection,
    pub revision: String,
    pub(super) changed: fn(&str) -> Error,
    pub(super) required_access: Option<crate::AgentAccess>,
}

impl SavedRoute {
    pub(crate) fn agent_requirement(&self) -> Option<crate::AgentAccess> {
        self.required_access
    }

    /// Local readers keep their diagnostic. An agent is bound to the captured grant.
    pub(crate) fn selector_for_error<'a>(&self, requested: &'a str) -> &'a str {
        match self.agent_requirement() {
            Some(_) => self.stored.agent.unwrap_or_default().selector_for_error(requested),
            None => requested,
        }
    }

    pub(crate) fn action_route(&self) -> culprit_protocol::SessionActionRoute {
        culprit_protocol::SessionActionRoute { connection: self.name.clone(), revision: self.revision.clone() }
    }

    /// The exact saved route that must have authorized an attached original.
    #[cfg(feature = "collector")]
    pub(crate) fn capture_route(&self) -> culprit_native_collector::collector::outbox::CaptureRoute<'_> {
        culprit_native_collector::collector::outbox::CaptureRoute {
            id: &self.stored.id,
            generation: &self.stored.generation,
        }
    }

    #[cfg(feature = "collector")]
    pub(crate) fn for_collection(mut self) -> Self {
        self.changed = |_| culprit_model::error_detail::CollectionStop::SourceChanged.error();
        self
    }

    pub(crate) fn require_query(&mut self) {
        self.required_access = Some(crate::AgentAccess::Query);
    }

    pub(crate) fn matches_row(&self, alias: &str, row: &StoredConnection) -> bool {
        if self.name != alias || self.stored.id != row.id || self.stored.generation != row.generation {
            return false;
        }
        let access = row.agent.unwrap_or_default();
        self.required_access.is_none_or(|required| required.allows(access))
    }

    pub(crate) fn changed_error(&self) -> Error {
        (self.changed)(&self.name)
    }
}

/// A durable route check keeps both the saved row and its installed qualifications at the commit boundary.
pub(crate) struct RouteStore {
    pub(super) store: Store,
    #[cfg(feature = "collector")]
    pub(super) qualifications: std::sync::Arc<crate::qualification_bindings::QualificationBindings>,
}

pub(crate) struct RouteCommitGuard<'a> {
    _store: crate::private_fs::FileLock,
    _route: &'a SavedRoute,
    #[cfg(feature = "collector")]
    _qualifications: crate::qualification_bindings::QualificationFence<'a>,
}

impl RouteStore {
    pub(crate) fn lock_current<'a>(&'a self, route: &'a SavedRoute) -> Result<RouteCommitGuard<'a>> {
        let store = self.store.lock_current(route)?;
        let native = revision(&route.stored)?;
        #[cfg(feature = "collector")]
        let qualifications = self.qualifications.fence()?;
        #[cfg(feature = "collector")]
        let native = qualifications.revision(&route.name, &native)?;
        if native != route.revision {
            return Err(route.changed_error());
        }
        Ok(RouteCommitGuard {
            _store: store,
            _route: route,
            #[cfg(feature = "collector")]
            _qualifications: qualifications,
        })
    }
}

#[cfg(feature = "collector")]
pub struct CaptureRoutePublication {
    routes: RouteStore,
    route: SavedRoute,
}

#[cfg(feature = "collector")]
impl CaptureRoutePublication {
    pub(crate) fn new(routes: RouteStore, route: SavedRoute) -> Self {
        Self { routes, route }
    }

    #[cfg(feature = "analytical-delivery")]
    pub(crate) fn recheck(&self) -> Result<()> {
        let _current = self.routes.lock_current(&self.route)?;
        Ok(())
    }
}

#[cfg(feature = "collector")]
impl culprit_native_collector::collector::outbox::CapturePublication for CaptureRoutePublication {
    fn publish<T>(self, capture: impl FnOnce() -> Result<T>) -> Result<T> {
        let _current = self.routes.lock_current(&self.route)?;
        capture()
    }
}

/// The saved row owns the generation. Native interfaces still carry a fixed-width wire fence.
pub(crate) fn revision(stored: &StoredConnection) -> Result<String> {
    serde_json::to_vec(&("saved-source-route-v3", &stored.id, &stored.generation))
        .map(|bytes| culprit_model::plan::digest(&bytes))
        .map_err(|_| culprit_model::error_detail::CollectionStop::InvalidPage.error())
}
