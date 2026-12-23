use super::fixture::opening;
use super::state_fixture::{budget, database_context, pressure};
use crate::operations::current::OperationalPopulation;
use crate::operations::queues::QueueKind;
use crate::operations::reads::current::OperationalRequest;
use crate::operations::reads::point;
use crate::row::{Val, replace};
use crate::session::FrozenRequest;
use crate::session::scripted::FakeRead;
use culprit_model::{Counter, SourceState};
use culprit_protocol::CollectionSubject;

#[tokio::test]
async fn unassigned_queue_scope_preserves_raw_work_without_publishing_complete_database_absence() {
    let queued = replace(&crate::operations::reads::queues::fixture::row(), &[("unattributed_count", Val::Int(1))]);
    let budget = budget();
    let mut reader = FakeRead::new(vec![Ok(vec![pressure(false)]), Ok(vec![queued])]);
    let declaration = OperationalRequest.capture(opening(CollectionSubject::Database, budget)).unwrap();
    let (coverage, mut batches) = declaration
        .read_one_family(&mut reader, &database_context(), point::Family::Queue(QueueKind::WorkerTasks), true)
        .await
        .unwrap();
    assert_eq!(coverage.state, SourceState::Partial);
    assert!(!coverage.complete_scope);
    assert_eq!(coverage.records, 1);
    assert_eq!(batches.len(), 1);
    let batch = batches.pop().unwrap();
    let OperationalPopulation::Queue(sample) = batch.population else { panic!("queue") };
    assert_eq!(sample.count, Counter::new(0));
    assert_eq!(sample.unattributed_count, Counter::new(1));
}
