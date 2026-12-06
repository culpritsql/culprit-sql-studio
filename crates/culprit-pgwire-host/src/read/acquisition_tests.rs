use super::*;
use crate::fixture as engine_ids;
use culprit_protocol::connection::ConnectionSpec;
use culprit_read::{ClientReadMetrics, ReaderObservation, ReaderObserver};
use std::sync::{Arc, Mutex};
fn connector() -> Connector {
    let roster = crate::fixture::roster();
    {
        let owner = roster.require(&engine_ids::POSTGRES).unwrap();
        Connector::new_in(
            &ConnectionSpec {
                engine: Some(engine_ids::POSTGRES),
                host: "no-native-dispatch.invalid".into(),
                user: Some("monitor".into()),
                ..Default::default()
            },
            owner,
            crate::policy::fixture(owner.id()),
        )
    }
    .unwrap()
}
#[derive(Default)]
struct Observations {
    counts: Arc<Mutex<Vec<u32>>>,
    shutdown: Arc<Mutex<Option<SourceShutdown>>>,
}
impl ReaderObserver<ClientReadMetrics> for Observations {
    fn reader_started(&self, owner: culprit_model::ResolvedEngine) -> ReaderObservation<ClientReadMetrics> {
        assert_eq!(owner.id(), engine_ids::POSTGRES);
        let counts = self.counts.clone();
        let shutdown = self.shutdown.clone();
        ReaderObservation {
            checkpoint: Arc::new(move |count, work| {
                assert!(work.is_some_and(|metrics| metrics.is_valid()));
                counts.lock().unwrap().push(count);
            }),
            settle: Box::new(move |result| *shutdown.lock().unwrap() = Some(result)),
        }
    }
    fn untracked_enrichment(&self) {
        panic!("no enrichment was dispatched");
    }
}
impl crate::connect::WireObserver for Observations {
    fn untracked_cancellation(&self) {
        panic!("no cancellation was dispatched");
    }
}
#[tokio::test]
async fn closing_an_undispatched_application_reader_checkpoints_and_settles_once() {
    let observer = Arc::new(Observations::default());
    let scope = ApplicationReadScope::new();
    let mut reader = ReadSession::application(
        connector().with_observer(Some(observer.clone())),
        crate::connect::COLLECTOR,
        scope.clone(),
    );
    assert_eq!(reader.deadline, scope.deadline);
    assert!(!reader.initialized);
    assert!(reader.client.is_none());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    drop(reader);
    assert_eq!(*observer.counts.lock().unwrap(), vec![0]);
    assert_eq!(*observer.shutdown.lock().unwrap(), Some(SourceShutdown::Quiescent));
}
#[test]
fn native_telemetry_constructor_keeps_its_original_budget_and_no_normal_observer() {
    let budget = CollectionBudget { max_queries: 7, ..Default::default() };
    let reader = ReadSession::new(connector(), budget.clone());
    assert_eq!(reader.budget, budget);
    assert!(reader.observation.is_none());
    assert!(reader.connection_work.as_ref().unwrap().snapshot().is_none());
    assert_eq!(reader.queries, 0);
    assert!(reader.client.is_none());
}
