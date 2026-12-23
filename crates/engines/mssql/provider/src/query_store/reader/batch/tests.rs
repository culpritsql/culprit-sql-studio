use super::*;
use crate::read::{Parameter, ReadResult};
use crate::resources::test_support::FakeRead;
use culprit_mssql_knowledge::query_store::reads::fixture::definition_row;
use culprit_mssql_knowledge::query_store::reads::reader::fixture::{identities, layout, lengths};
use culprit_mssql_knowledge::query_store::reads::replicas::fixture::row as replica;
use culprit_mssql_knowledge::session::SqlServerSession;

struct ReconnectingRead {
    native: FakeRead,
}
#[async_trait::async_trait]
impl SqlServerSession for ReconnectingRead {
    fn engine(&self) -> culprit_model::Engine {
        crate::conn::standalone_owner()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.native.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.native.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        Some(if self.native.queries() < 3 { 1 } else { 2 })
    }
    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}

impl NativeRead for ReconnectingRead {}

#[tokio::test]
async fn a_transport_reconnect_after_native_authority_does_not_inherit_cached_population_or_payload_proof() {
    let definition = definition_row("SELECT 1");
    let native = FakeRead::new(vec![
        Ok(vec![layout()]),
        Ok(vec![replica(1, 1, None), replica(7, 2, None)]),
        Ok(vec![lengths(&definition)]),
    ]);
    let mut reader = Reader::new(ReconnectingRead { native });
    let catalog = reader.prepare_population_batch(1, 60).await.unwrap();
    reader.select_batch_population(Some(&NativeIdentity::new("7"))).await.unwrap();
    let error = reader.query_definitions(&["3".into()], &identities(&definition), 256).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(!reader.is_population_batch());
    assert_eq!(reader.population_catalog(), Some(&catalog), "raw discovery is retained without enrichment authority");
    assert!(reader.finish_population_batch().await.is_err());
    assert_eq!(reader.queries(), 3, "no payload or copied recheck can authorize the replacement connection");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().native.closed, 1);
}
