//! A connection is a route; the requested subject is the resource whose native identity the adapter must verify.
use super::{Deserialize, Result, Serialize, TS, TelemetryCollection};
use culprit_model::{
    error_detail::CollectionStop,
    identity::{SharedResourceIdentity, SharedResourceKind},
    time::canonical_time,
};
use culprit_protocol::CollectionBudget;
#[cfg(test)]
use {
    culprit_model::identity::NativeIdentity,
    culprit_protocol::{CollectionSubject, CollectionTarget},
};

pub const MAX_RESOURCE_COLLECTIONS: usize = 32;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ResourceDiscoveryRequest {
    pub kind: SharedResourceKind,
    pub budget: CollectionBudget,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct CollectionResource {
    pub identity: SharedResourceIdentity,
    /// The adapter advertises native routes, independently of the connection used for future captures.
    pub collections: Vec<TelemetryCollection>,
    pub observed_at: String,
}

impl CollectionResource {
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && canonical_time(&self.observed_at).is_ok()
            && !self.collections.is_empty()
            && self.collections.len() <= MAX_RESOURCE_COLLECTIONS
            && self
                .collections
                .iter()
                .enumerate()
                .all(|(index, collection)| !self.collections[..index].contains(collection))
    }
}

pub const MAX_DISCOVERED_RESOURCES: usize = 128;

impl ResourceDiscoveryRequest {
    pub fn validate_result(&self, resources: &[CollectionResource]) -> Result<()> {
        self.budget.validate()?;
        let mut seen = std::collections::BTreeSet::new();
        if resources.len() > MAX_DISCOVERED_RESOURCES
            || resources.len() > self.budget.page_rows as usize
            || resources.iter().any(|resource| {
                !resource.is_valid()
                    || resource.identity.kind != self.kind
                    || !resource.identity.telemetry_id().is_ok_and(|id| seen.insert(id))
            })
            || !serde_json::to_vec(resources).is_ok_and(|bytes| bytes.len() <= self.budget.page_bytes as usize)
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CollectionResource, CollectionSubject, CollectionTarget, NativeIdentity, ResourceDiscoveryRequest,
        SharedResourceIdentity, SharedResourceKind, TelemetryCollection,
    };

    fn pool(namespace: &str) -> SharedResourceIdentity {
        SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new(namespace),
            native: NativeIdentity::new("pool"),
        }
    }

    #[test]
    fn shared_requests_require_the_exact_native_resource_and_cannot_fall_back_to_the_connection_database() {
        let wanted = pool("server-one");
        let subject = CollectionSubject::Shared { resource: wanted.clone() };
        let matching = CollectionTarget::Shared(wanted);
        assert!(subject.accepts(&matching));
        assert_eq!(subject.assignment_key("connection-a").unwrap(), subject.assignment_key("connection-b").unwrap());
        assert!(!subject.accepts(&CollectionTarget::Shared(pool("server-two"))));
        let database = CollectionTarget::Database(culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "member",
            "fixture.invalid",
            1433,
            None,
        ));
        assert!(!subject.accepts(&database));
        assert!(!CollectionSubject::Database.accepts(&matching));
        assert!(subject.require_database().is_err());
        let changed = CollectionSubject::Shared { resource: pool("server-two") };
        assert_ne!(subject.assignment_key("connection-a").unwrap(), changed.assignment_key("connection-a").unwrap());
    }

    #[test]
    fn discovery_rejects_duplicate_wrong_scope_or_unbounded_resource_descriptions() {
        let request = ResourceDiscoveryRequest { kind: SharedResourceKind::Pool, budget: Default::default() };
        let valid = CollectionResource {
            identity: pool("server-one"),
            collections: vec![TelemetryCollection::ResourceHistory],
            observed_at: "2026-11-13T10:00:00Z".into(),
        };
        request.validate_result(std::slice::from_ref(&valid)).unwrap();
        assert!(request.validate_result(&[valid.clone(), valid.clone()]).is_err());
        let mut invalid = valid.clone();
        invalid.identity.kind = SharedResourceKind::Instance;
        assert!(request.validate_result(&[invalid]).is_err());
        let mut invalid = valid.clone();
        invalid.collections.push(TelemetryCollection::ResourceHistory);
        assert!(request.validate_result(&[invalid]).is_err());
        let mut invalid = valid.clone();
        invalid.identity.namespace.id.clear();
        assert!(request.validate_result(&[invalid]).is_err());
        let mut invalid = valid;
        invalid.observed_at = "unknown".into();
        assert!(request.validate_result(&[invalid]).is_err());
    }
}
