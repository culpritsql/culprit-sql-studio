//! Which node answers, on the cluster of three.
use super::{CLUSTER, Endpoint, spec, whole::sessions};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::telemetry::*;
use culprit_pgwire_host::{COLLECTOR, query_one};
use culprit_portable_roster::engine_ids;
use culprit_protocol::SourceShutdown;
use culprit_yugabyte_knowledge::own_node::{self, OwnNode};
use culprit_yugabyte_provider::{YugabyteProvider, native_test_support as native};

/// What each way to look it up says about this server. A release with a function for it has all of them too.
pub(in super::super) async fn looked_up(client: &tokio_postgres::Client) -> culprit_model::Result<Vec<Option<String>>> {
    let mut said = vec![];
    for way in own_node::looked_up().iter().chain([&OwnNode::LookedUp.uuid()]) {
        let row = query_one(client, &format!("SELECT pg_catalog.replace({way}::text,'-','') AS node")).await?;
        said.push(row.and_then(|row| row.text("node")));
    }
    Ok(said)
}

pub(in super::super) async fn connect(endpoint: Endpoint) -> culprit_model::Result<tokio_postgres::Client> {
    let owner = culprit_portable_roster::builtin_roster().require(&engine_ids::YUGABYTE)?;
    let connector = culprit_yugabyte_provider::native_test_connector(&spec(endpoint, "yugabyte"), owner)?;
    connector.connect_unsettled_for_test(COLLECTOR).await
}

#[tokio::test]
#[ignore = "requires the seeded disposable three-node cluster and CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_every_endpoint_of_the_cluster_names_the_server_that_answers() {
    let _fixture = CLUSTER.lock().await;
    for endpoint in [Endpoint::First, Endpoint::Second, Endpoint::Third, Endpoint::Pool] {
        let node = endpoint.node();
        let client = connect(endpoint).await.unwrap();
        client.simple_query(own_node::BE_SAMPLED).await.unwrap();
        let said = looked_up(&client).await.unwrap();
        println!("{endpoint:?} is {node}: {said:?}");
        assert!(said.iter().flatten().all(|named| *named == node), "{endpoint:?} is {node}: {said:?}");
        assert_eq!(said[0].as_ref(), Some(&node), "{endpoint:?} has a sample of this session");
        assert_eq!(said.last(), Some(&Some(node.clone())), "{endpoint:?}");
        assert_eq!(native::read_probe(&client).await.unwrap().node.as_ref(), Some(&node), "{endpoint:?}");

        // The list has no session of Culprit and no worker of the connection manager.
        let direct = if matches!(endpoint, Endpoint::Pool) { Endpoint::Third } else { endpoint };
        let somebody = connect(direct).await.unwrap();
        somebody.simple_query("SET application_name='culprit_cluster_somebody'").await.unwrap();
        let provider = YugabyteProvider::new(&spec(endpoint, "culprit_cluster_monitor")).unwrap();
        let live = sessions(&provider).await.unwrap();
        drop(somebody);
        assert!(live.sessions.iter().any(|session| session.id.starts_with(&format!("{node}/"))), "{endpoint:?}");
        // A poll knows the release only from what the server said to the login.
        let provider = super::super::YugabyteBinding::bind(provider);
        let request = CollectionRequest {
            subject: culprit_protocol::CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: Default::default(),
        };
        let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
        let polled = source.describe().await.unwrap();
        assert!(serde_json::to_string(&polled).unwrap().contains(&node), "{endpoint:?}: {polled:?}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
