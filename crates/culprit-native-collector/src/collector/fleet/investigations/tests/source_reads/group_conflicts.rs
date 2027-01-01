//! A group gave up changes of one member, and the incident asks that member whose they were.
use super::*;
use crate::capture_fixtures::group_replication::{group_members_evidence, group_read_at};
use culprit_core::{ObservationBody, facts::EngineFact};
use culprit_model::Counter;
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset,
    conflict_losers::{CONFLICT_LOSERS_SOURCE, ConflictLoser, ConflictRequest},
    facts::MysqlFact,
    group_replication::MysqlGroupReplicationPoint,
    source_question::{MysqlAnswer, MysqlQuestion},
};
use culprit_protocol::declared_reads::ReadRow;

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mysql(MysqlQuestion::ConflictLosers);
const ASKED: [&str; 2] = ["2020-01-01T12:05:02Z", "2020-01-01T12:05:03Z"];

/// What the member has counted since it joined, at that minute of an hour.
fn counted(minute: u32, given_up: u64) -> Frame {
    let times = [0, 1].map(|second| format!("2020-01-01T12:{minute:02}:0{second}Z"));
    let members = [("bbbbbbbb-0000-4000-8000-000000000002", "ONLINE")];
    let (source, mut records) = group_read_at(group_members_evidence(&members), times);
    for record in &mut records {
        let TelemetryRecord::Operational(row) = record else { panic!("rows of a group") };
        let ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MysqlGroupReplication(point))) = &mut row.body else {
            panic!("rows of a group")
        };
        if let MysqlGroupReplicationPoint::Statistics(statistics) = point.as_mut() {
            statistics.local_rollback = Some(Counter::new(given_up));
        }
    }
    Frame { source, records }
}

/// The group refused ten of its changes between two reads. The runtime reads the second one.
pub(in crate::collector::fleet::investigations::tests) async fn fixture() -> Harness {
    let mut fixture = Harness::with_shared_original(counted(0, 5)).await;
    fixture.backend.shared = Some(counted(5, 15));
    that_answers(fixture, QUESTION, "fixture.conflict-losers")
}

/// The member knows one account that got the error.
pub(in crate::collector::fleet::investigations) fn frame(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> Frame {
    let SourceReadPrerequisite::Mysql(proof) = &focus.prerequisite else { panic!("a question of MySQL") };
    let asked = ConflictRequest::about(proof.given_up_writes().unwrap()).unwrap();
    let losers = vec![ConflictLoser { login: "import".into(), host: "10.0.0.7".into() }];
    let found = asked.answer(ASKED[0].into(), "2020-01-01T06:00:00Z".into(), losers).unwrap();
    let [observed_from, observed_until] = ASKED.map(String::from);
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition().clone(),
        observed_from: observed_from.clone(),
        observed_until: observed_until.clone(),
        database_writable: None,
    };
    let row = culprit_core::Observation::engine_sample(
        CONFLICT_LOSERS_SOURCE,
        found.key().unwrap(),
        EngineFact::Mysql(MysqlFact::ConflictLosers(Box::new(found))),
    );
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: SourcePartition::Target,
            source: CONFLICT_LOSERS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::source_read(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlCaptureDataset::ConflictLosers)),
                    records: 1,
                    observed_from,
                    observed_until,
                    sources: vec![StateSourceCoverage::collected(CONFLICT_LOSERS_SOURCE.into(), 1)],
                },
                focus.question,
                focus.key().unwrap(),
                context,
            ),
        },
        records: vec![TelemetryRecord::Operational(row)],
    }
}

/// The conflicts are over when somebody counts them. The question comes all the same.
#[tokio::test]
async fn the_incident_about_write_conflicts_names_whose_changes_were_given_up() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await, "the incident has everything that the question needs");
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    let Outcome::FocusedComplete { result: found } = &result.outcome else { panic!("no answer") };
    let answered = found.capture.clone();
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    let analyzed =
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    assert_eq!(analyzed, 1);
    // Nothing more is asked about the conflicts, so their incident is only in the history now.
    let [revision] = runtime.revisions(&answered).await.try_into().unwrap();
    let incident = revision.episode;
    let state = &incident.source_reads.get(QUESTION).expect("it asked").state;
    let SourceReadStageState::Answered { answer } = state else { panic!("no answer: {state:?}") };
    let SourceReadAnswer::Mysql(MysqlAnswer::ConflictLosers(answer)) = answer.as_ref() else { panic!() };
    assert_eq!(answer.found.losers.len(), 1);
    runtime.reconcile().await;
    assert!(!runtime.enroll().await, "it's asked once");
}
