//! The storage of a YugabyteDB node is slow, and the incident asks that node who else worked there.
use super::*;
use crate::capture_fixtures::diagnostic_originals::{YSQL_NODE, ysql_storage_wait_evidence};
use culprit_core::facts::EngineFact;
use culprit_model::{Counter, NativeQueryIdentity, error_detail::CollectionStop, plan::ActivityClient};
use culprit_yugabyte_knowledge::{
    capture_dataset::YugabyteCaptureDataset,
    evidence::YugabyteFact,
    node_work::{NODE_WORK_SOURCE, NodeWork, NodeWorker},
    source_question::{YugabyteAnswer, YugabyteQuestion},
    statements::node_member,
};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Yugabyte(YugabyteQuestion::NodeWork);
const ASKED: [&str; 2] = ["2020-01-01T12:00:02Z", "2020-01-01T12:00:03Z"];

/// The operational read says which node answered, and since when its process runs. The incident is about the whole
/// database, as every incident of that read.
pub(in crate::collector::fleet::investigations::tests) async fn fixture() -> Harness {
    let (mut source, records) = ysql_storage_wait_evidence();
    let SourceObservation::Snapshot { snapshot, .. } = source.observation else { panic!("the fixture has a snapshot") };
    let node = NativeReadContext {
        target: source.target.clone(),
        partition: SourcePartition::InstanceLocal {
            member: node_member(YSQL_NODE),
            epoch: Some("2020-01-01T05:00:00Z".into()),
        },
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: None,
    };
    source.observation = SourceObservation::snapshot_acquisition(snapshot, node, None);
    let read = Frame { source, records };
    let mut fixture = Harness::with_activity(quiet_poll_after(&read)).await;
    fixture.read_before(read).await;
    that_answers(fixture, QUESTION, "fixture.node-work")
}

/// An import sent 71 of 100 calls in the 30 seconds in which the request waited.
pub(in crate::collector::fleet::investigations) fn frame(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> Frame {
    let SourceReadPrerequisite::Yugabyte(proof) = &focus.prerequisite else { panic!("a question of YugabyteDB") };
    let query = [("database_oid", "16384"), ("userid", "16391"), ("node", YSQL_NODE)];
    let import = NodeWorker {
        client: ActivityClient {
            application: Some("nightly-import".into()),
            user: Some("batch".into()),
            host: Some("10.2.3.4".into()),
        },
        database: Some("app".into()),
        query: NativeQueryIdentity {
            query_id: "7".into(),
            qualifiers: query.map(|(name, value)| (name.to_owned(), value.to_owned())).into(),
        },
        statement: None,
        session: Some(format!("{YSQL_NODE}/4820")),
        started_at: None,
        sessions: 1,
        amount: Counter::new(71),
        same_tablets: Some(false),
        ended: false,
    };
    let work = NodeWork {
        request: proof.node_work().clone(),
        observed_at: ASKED[0].into(),
        workers: vec![import],
        total: Counter::new(100),
    };
    let [observed_from, observed_until] = ASKED.map(String::from);
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition().clone(),
        observed_from: observed_from.clone(),
        observed_until: observed_until.clone(),
        database_writable: None,
    };
    let row = culprit_core::Observation::engine_sample(
        NODE_WORK_SOURCE,
        work.key().unwrap(),
        EngineFact::Yugabyte(YugabyteFact::NodeWork(Box::new(work))),
    );
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: SourcePartition::Target,
            source: NODE_WORK_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::source_read(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Yugabyte(YugabyteCaptureDataset::NodeWork)),
                    records: 1,
                    observed_from,
                    observed_until,
                    sources: vec![StateSourceCoverage::observed(NODE_WORK_SOURCE.into(), 1, true)],
                },
                focus.question,
                focus.key().unwrap(),
                context,
            ),
        },
        records: vec![TelemetryRecord::Operational(row)],
    }
}

async fn the_incident(runtime: &Runtime) -> DiagnosticEpisode {
    let checkpoints = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await;
    let episodes = checkpoints.unwrap().checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes);
    let [incident] = episodes.collect::<Vec<_>>().try_into().unwrap();
    incident
}

#[tokio::test]
async fn the_incident_about_slow_storage_names_who_gave_it_the_most_work() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await, "the incident has everything that the question needs");
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    let analyzed =
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    assert_eq!(analyzed, 1);
    let incident = the_incident(&runtime).await;
    let state = &incident.source_reads.get(QUESTION).expect("it asked").state;
    let SourceReadStageState::Answered { answer } = state else { panic!("no answer: {state:?}") };
    let SourceReadAnswer::Yugabyte(YugabyteAnswer::NodeWork(answer)) = answer.as_ref() else { panic!("{answer:?}") };
    let [said] = answer.words().try_into().unwrap();
    let said = said.render();
    assert!(said.starts_with("nightly-import, batch@10.2.3.4 likely had a part in it: 71% of the calls"), "{said}");
    runtime.reconcile().await;
    assert!(!runtime.enroll().await, "it's asked once");
}

/// The question goes through up to four nodes, and the server ends it if they need too long together.
#[tokio::test]
async fn an_incident_says_that_the_question_who_worked_there_ran_out_of_time() {
    use culprit_checks::views::incident_history::ReportedEpisode;
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    runtime.fixture.backend.focus_failure = Some(CollectionStop::TimedOut);
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::TimedOut));
    runtime.finish(result.outcome).await;
    let incident = the_incident(&runtime).await;
    let words: Vec<_> = incident.native_guidance().read_reasons.iter().map(|reason| reason.render()).collect();
    for said in
        ["Who else worked on the node while this happened?", "This follow-up ran out of time before it had everything."]
    {
        assert!(words.iter().any(|word| word == said), "{words:?}");
    }
    runtime.reconcile().await;
    assert!(!runtime.enroll().await, "a node with so much to do isn't asked again");
}
