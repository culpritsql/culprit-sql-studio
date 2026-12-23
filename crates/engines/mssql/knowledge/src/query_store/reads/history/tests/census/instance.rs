//! Controlled native-shaped transport exercises production reader/decoder/closure; not platform/cost acceptance.
use crate::activity::reads::held::census_scope::CensusScope;
use crate::query_store::reads::history::fixture::instance;
use culprit_model::{EngineId, SharedResourceKind};
use culprit_protocol::CollectionSubject;

#[tokio::test]
async fn constructor_refuses_foreign_engine_node_or_pool_before_any_native_source_work() {
    for case in ["foreign-engine", "node", "pool"] {
        let mut resource = instance().await;
        match case {
            "foreign-engine" => resource.engine = EngineId::from_static("postgres"),
            "node" => resource.kind = SharedResourceKind::Node,
            "pool" => resource.kind = SharedResourceKind::Pool,
            _ => unreachable!(),
        }
        let subject = CollectionSubject::Shared { resource };
        assert!(CensusScope::from_subject(&subject).is_err(), "{case}");
    }
}
