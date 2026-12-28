use super::*;
use crate::mysql::Provider;
use culprit_protocol::connection::ConnectionSpec;
use support::{Conn, Queryable};

pub(super) struct Topology {
    source: ConnectionSpec,
    replica: ConnectionSpec,
    source_owner: String,
    replica_owner: String,
    pub channel: String,
    pub table: String,
    pub source_host: String,
    pub source_uuid: String,
}

impl Topology {
    pub fn load() -> Self {
        let source_owner = environment("SOURCE_OWNER");
        let replica_owner = environment("REPLICA_OWNER");
        assert!(valid_owner(&source_owner) && valid_owner(&replica_owner) && source_owner != replica_owner);
        let channel = environment("CHANNEL");
        let table = environment("TABLE");
        assert_eq!(channel, format!("culprit_{source_owner}_moving"));
        assert_eq!(table, format!("culprit_moving_{source_owner}"));
        let source_host = environment("SOURCE_HOST");
        assert!(source_host.starts_with("culprit-smoke-") && source_host.ends_with(&format!("-{source_owner}")));
        let source_uuid = environment("SOURCE_UUID");
        required(culprit_mysql_knowledge::instance::resource(Flavor::Mysql, &source_uuid), "native source UUID");
        let source = specification("SOURCE_PORT", "root".into(), environment("SOURCE_PASSWORD"));
        let replica = specification("REPLICA_PORT", environment("MONITOR_USER"), environment("MONITOR_PASSWORD"));
        assert_ne!(source.port, replica.port, "the topology has two independent loopback endpoints");
        Self { source, replica, source_owner, replica_owner, channel, table, source_host, source_uuid }
    }

    pub fn replica(&self) -> Box<dyn Provider> {
        required(crate::mysql::real_server::provider(&self.replica), "moving replica provider")
    }

    pub async fn guard(&self) -> (Conn, String) {
        let mut client = required(
            support::open_operational_control(&self.source, &self.source_owner).await,
            "owned source connection",
        );
        let source_native = tokio::time::timeout(
            Duration::from_secs(5),
            client.query_first::<(String, u64, String, String), _>(
                "/* culprit */ SELECT @@hostname,@@GLOBAL.server_id,@@GLOBAL.server_uuid,VERSION()",
            ),
        )
        .await
        .expect("bounded native source ownership read")
        .map_err(support::fixture_error);
        let replica_native =
            required(support::moving_replica_identity(&self.replica, &budget()).await, "native replica ownership");
        let source_native = required(source_native, "native source ownership").expect("one source identity");
        assert_eq!(source_native.0, format!("culprit-smoke-mysql-{}", self.source_owner));
        assert_eq!(source_native.1, 101);
        assert_eq!(source_native.2, self.source_uuid);
        assert!(source_native.3.starts_with("8.4."), "only the verified MySQL8.4 native dialect is admitted");
        assert_eq!(replica_native.0, format!("culprit-smoke-mysql-{}", self.replica_owner));
        assert_eq!(replica_native.1, 102);
        required(
            culprit_mysql_knowledge::instance::resource(Flavor::Mysql, &replica_native.2),
            "native replica UUID shape",
        );
        assert_ne!(replica_native.2, self.source_uuid);
        let version = replica_native.3;
        assert!(version.starts_with("8.4."));
        // This same source connection remains held from its original native owner check through the bounded write.
        (client, version)
    }

    pub async fn write(&self, mut client: Conn) {
        let values = (1..=32).map(|id| format!("({id},{})", id * 7)).collect::<Vec<_>>().join(",");
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.query_drop(format!(
                "/* culprit */ INSERT INTO culprit_smoke.{} (id,value) VALUES {values}",
                self.table
            )),
        )
        .await;
        let shutdown = tokio::time::timeout(Duration::from_secs(3), client.disconnect()).await;
        required(
            shutdown.expect("owned write connection close deadline").map_err(support::fixture_error),
            "owned write connection close",
        );
        required(
            result.expect("bounded owned fixture write deadline").map_err(support::fixture_error),
            "bounded owned fixture write",
        );
    }
}

fn specification(port: &str, user: String, password: String) -> ConnectionSpec {
    let port = environment(port).parse::<u16>().expect("owned moving fixture port");
    assert!(port > 0);
    ConnectionSpec {
        engine: Some(culprit_portable_roster::engine_ids::MYSQL),
        host: "127.0.0.1".into(),
        port: Some(port),
        user: Some(user),
        password: Some(password.into()),
        database: Some("culprit_smoke".into()),
        ..Default::default()
    }
}

fn environment(name: &str) -> String {
    std::env::var(format!("CULPRIT_MYSQL_MOVING_{name}"))
        .unwrap_or_else(|_| panic!("missing owned moving fixture {name}"))
}
