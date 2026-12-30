use super::fixture::{identities, layout, lengths};
use super::*;
use crate::query_store::reads::fixture::definition_row;
use crate::query_store::reads::replicas::fixture::row as replica;
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use crate::sql_parameter::SqlParameter;

struct ReconnectingRead {
    native: FakeRead,
}
#[async_trait::async_trait]
impl SqlServerSession for ReconnectingRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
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

#[test]
fn the_load_that_a_read_measured_is_told_to_the_session_below() {
    let uses = culprit_protocol::recipes::ReadUse { workers: false, ..culprit_protocol::recipes::ReadUse::EVERYTHING };
    let mut reader = Reader::new(FakeRead::new(vec![]).declaring(uses).going_anyway());
    let load = culprit_model::MeasuredLoad {
        scope: culprit_model::MeasurementScope::Server,
        resource: culprit_model::LimitedResource::Cpu,
    };
    reader.measured_loads(culprit_protocol::read_metrics::ReadLoads::passed(vec![load]));
    assert_eq!((reader.declared_use(), reader.session().measured_loads.passed.as_slice()), (uses, [load].as_slice()));
    assert_eq!(reader.when_busy(), culprit_protocol::recipes::WhenBusy::GoesAnyway);
}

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
