use super::*;
use culprit_protocol::SourceShutdown;
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Mutex;

#[derive(Default)]
struct Observed {
    queries: Option<u32>,
    setup_queries: Option<u32>,
    settlement: Option<SourceShutdown>,
}
struct Observer(Arc<Mutex<Observed>>);
impl ReaderObserver<crate::ReaderWork> for Observer {
    fn reader_started(&self, owner: culprit_model::ResolvedEngine) -> ReaderObservation<crate::ReaderWork> {
        assert_eq!(owner.id(), culprit_mssql_portable::ID);
        let work = self.0.clone();
        let settlement = self.0.clone();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, frame: Option<crate::ReaderWork>| {
                let mut observed = work.lock().unwrap();
                observed.queries = Some(queries);
                observed.setup_queries = frame.unwrap().setup.map(|(queries, _)| queries);
            }),
            settle: Box::new(move |shutdown| settlement.lock().unwrap().settlement = Some(shutdown)),
        }
    }
    fn untracked_enrichment(&self) {
        panic!("this read owns its setup and source work")
    }
}

#[tokio::test]
async fn observed_read_owner_records_measured_zero_setup_without_dispatching_or_renewing_its_budget() {
    let observed = Arc::new(Mutex::new(Observed::default()));
    let mut pool = Pool::new(tiberius::Config::new(), None);
    pool.observation = Some(Arc::new(Observer(observed.clone())));
    let budget = CollectionBudget { max_queries: 7, ..Default::default() };
    let mut reader = ReadSession::new(Arc::new(pool), budget.clone());
    assert_eq!(reader.queries(), 0);
    assert!(reader.client.is_none());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let observed = observed.lock().unwrap();
    assert_eq!(observed.queries, Some(0));
    assert_eq!(observed.setup_queries, Some(0));
    assert_eq!(observed.settlement, Some(SourceShutdown::Quiescent));
    assert_eq!(reader.budget, budget);
}
#[test]
fn source_and_qualification_readers_remain_unobserved_without_a_normal_invocation_context() {
    let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
    let reader = ReadSession::new(pool, CollectionBudget::default());
    assert!(reader.observation.is_none());
    assert!(reader.connection_work.is_none());
    assert!(reader.session_setup.is_none());
}
