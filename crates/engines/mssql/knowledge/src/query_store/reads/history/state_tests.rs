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
async fn requests_of_an_unknown_database_leave_its_queue_incomplete_unless_all_wait_for_the_same_workers() {
    for (kind, complete, state) in [
        (QueueKind::WorkerTasks, true, SourceState::Collected),
        (QueueKind::MemoryGrants, false, SourceState::Partial),
        (QueueKind::CompilationRequests, false, SourceState::Partial),
    ] {
        let queued = replace(&crate::operations::reads::queues::fixture::row(), &[("unattributed_count", Val::Int(1))]);
        let budget = budget();
        let mut reader = FakeRead::new(vec![Ok(vec![pressure(false)]), Ok(vec![queued])]);
        let declaration = OperationalRequest.capture(opening(CollectionSubject::Database, budget)).unwrap();
        let (coverage, mut batches) = declaration
            .read_one_family(&mut reader, &database_context(), point::Family::Queue(kind), true)
            .await
            .unwrap();
        assert_eq!((coverage.state, coverage.complete_scope, coverage.records), (state, complete, 1), "{kind:?}");
        assert_eq!(batches.len(), 1);
        let batch = batches.pop().unwrap();
        let OperationalPopulation::Queue(sample) = batch.population else { panic!("queue") };
        assert_eq!(sample.count, Counter::new(0));
        assert_eq!(sample.unattributed_count, Counter::new(1), "the row says that its database is unknown");
    }
}
