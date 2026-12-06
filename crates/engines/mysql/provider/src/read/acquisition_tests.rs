use super::*;
use culprit_protocol::connection::ConnectionSpec;
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Mutex;

#[derive(Default)]
struct CapturedReader {
    started: u32,
    checkpoints: Vec<(u32, Option<ReadWorkMetrics>)>,
    settlement: Option<SourceShutdown>,
}

struct Observer(Arc<Mutex<CapturedReader>>);

impl ReaderObserver<ReadWorkMetrics> for Observer {
    fn reader_started(&self, owner: culprit_model::ResolvedEngine) -> ReaderObservation<ReadWorkMetrics> {
        assert_eq!(owner.id(), culprit_mysql_portable::ID);
        self.0.lock().unwrap().started += 1;
        let checkpoint = self.0.clone();
        let settle = self.0.clone();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, metrics| {
                checkpoint.lock().unwrap().checkpoints.push((queries, metrics))
            }),
            settle: Box::new(move |shutdown| settle.lock().unwrap().settlement = Some(shutdown)),
        }
    }

    fn untracked_enrichment(&self) {
        panic!("the owned reader does not use interactive enrichment")
    }
}

fn connector() -> Connector {
    Connector::new(&ConnectionSpec {
        engine: Some(culprit_core::engine_ids::MYSQL),
        host: "no-native-dispatch.invalid".into(),
        user: Some("monitor".into()),
        ..Default::default()
    })
    .unwrap()
}
#[tokio::test]
async fn observed_client_and_control_accounting_share_one_original_reader_and_allowance() {
    let captured = Arc::new(Mutex::new(CapturedReader::default()));
    let mut connector = connector();
    connector.observation = Some(Arc::new(Observer(captured.clone())));
    let budget = CollectionBudget { max_queries: 3, ..Default::default() };
    let mut reader = ReadSession::new(Arc::new(connector), budget.clone(), Scope::Server);
    let clone = reader.accounting.clone();
    clone.control_query("SELECT private_control_canary").complete(&Ok::<(), mysql_async::Error>(()), 0, 0);
    assert_eq!(reader.query_count(), 1);
    assert_eq!(reader.accounting.budget, budget);
    assert!(reader.peer.is_none());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let captured = captured.lock().unwrap();
    assert_eq!(captured.started, 1);
    let counts: Vec<_> = captured.checkpoints.iter().map(|(queries, _)| *queries).collect();
    assert!(!counts.is_empty());
    assert!(counts.into_iter().all(|queries| queries == 1));
    let metrics = captured.checkpoints.last().unwrap().1.as_ref().unwrap();
    assert_eq!(metrics.active_tasks, 0);
    assert_eq!(metrics.templates[0].completed_tasks, 1);
    assert_eq!(captured.settlement, Some(SourceShutdown::Quiescent));
}
#[test]
fn source_readers_with_no_normal_context_keep_their_original_telemetry_accounting() {
    let budget = CollectionBudget { max_queries: 3, ..Default::default() };
    let reader = ReadSession::new(Arc::new(connector()), budget.clone(), Scope::Server);
    assert_eq!(reader.accounting.budget, budget);
    assert!(reader.observation.is_none());
    assert!(reader.accounting.connection_work.as_ref().unwrap().snapshot().is_none());
    assert_eq!(reader.query_count(), 0);
    assert!(reader.peer.is_none());
    assert!(reader.accounting.observation.is_none());
}
