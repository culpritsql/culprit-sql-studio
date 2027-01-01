//! A member of a MySQL group is missing, and the incident asks the server that keeps the list what it logged about it.
use super::*;
use crate::capture_fixtures::group_replication::{group_members_evidence, group_read_at};
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    member_log::{MEMBER_LOG_SOURCE, MemberLogEntry, MemberLogEvent},
    source_question::{MysqlAnswer, MysqlQuestion},
};
use culprit_protocol::declared_reads::ReadRow;

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mysql(MysqlQuestion::GroupMemberLog);
const ASKED: [&str; 2] = ["2020-01-01T12:10:02Z", "2020-01-01T12:10:03Z"];

/// The list of one server, at that minute of an hour.
fn list(minute: u32, others: &[&str]) -> Frame {
    const OWN: &str = "bbbbbbbb-0000-4000-8000-000000000002";
    let members: Vec<_> = std::iter::once(OWN).chain(others.iter().copied()).map(|id| (id, "ONLINE")).collect();
    let times = [0, 1].map(|second| format!("2020-01-01T12:{minute:02}:0{second}Z"));
    let (source, records) = group_read_at(group_members_evidence(&members), times);
    Frame { source, records }
}

/// Two lists in a row lack the member `c`, which the list before them had. The runtime reads the last one.
pub(in crate::collector::fleet::investigations::tests) async fn fixture() -> Harness {
    let mut fixture = Harness::with_shared_original(list(0, &["b", "c"])).await;
    fixture.read_before(list(5, &["b"])).await;
    fixture.backend.shared = Some(list(10, &["b"]));
    that_answers(fixture, QUESTION, "fixture.group-member-log")
}

/// The server logged that it couldn't reach the member, and that the group took it out.
pub(in crate::collector::fleet::investigations) fn frame(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> Frame {
    let SourceReadPrerequisite::Mysql(proof) = &focus.prerequisite else { panic!("a question of MySQL") };
    let asked = culprit_mysql_knowledge::member_log::MemberLogRequest::about(proof.member_loss().unwrap()).unwrap();
    let entry = |(event, at): (MemberLogEvent, &str)| MemberLogEntry { logged_at: at.into(), event };
    let entries = [
        (MemberLogEvent::Removed, "2020-01-01T12:01:18.000000Z"),
        (MemberLogEvent::Unreachable, "2020-01-01T12:01:05.000000Z"),
    ];
    let log = asked.answer(ASKED[0].into(), entries.map(entry).into()).unwrap();
    let [observed_from, observed_until] = ASKED.map(String::from);
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition().clone(),
        observed_from: observed_from.clone(),
        observed_until: observed_until.clone(),
        database_writable: None,
    };
    let row = culprit_core::Observation::engine_sample(
        MEMBER_LOG_SOURCE,
        log.key().unwrap(),
        culprit_core::facts::EngineFact::Mysql(MysqlFact::GroupMemberLog(Box::new(log))),
    );
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: SourcePartition::Target,
            source: MEMBER_LOG_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::source_read(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlCaptureDataset::GroupMemberLog)),
                    records: 1,
                    observed_from,
                    observed_until,
                    sources: vec![StateSourceCoverage::observed(MEMBER_LOG_SOURCE.into(), 1, true)],
                },
                focus.question,
                focus.key().unwrap(),
                context,
            ),
        },
        records: vec![TelemetryRecord::Operational(row)],
    }
}

#[tokio::test]
async fn the_incident_about_a_missing_member_says_what_the_server_logged() {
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
    let checkpoints = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await;
    let episodes = checkpoints.unwrap().checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes);
    let [incident] = episodes.collect::<Vec<_>>().try_into().unwrap();
    let state = &incident.source_reads.get(QUESTION).expect("it asked").state;
    let SourceReadStageState::Answered { answer } = state else { panic!("no answer: {state:?}") };
    let SourceReadAnswer::Mysql(MysqlAnswer::GroupMemberLog(answer)) = answer.as_ref() else { panic!() };
    let said = answer.words().render();
    assert!(said.starts_with("c.example:3306 became unreachable first, at"), "{said}");
    runtime.reconcile().await;
    assert!(!runtime.enroll().await, "it's asked once");
}

/// The operational read of a server also finds the way for the incidents of its databases, and the list of its group
/// doesn't. So the list leaves the way to that read wherever somebody plans it.
#[tokio::test]
async fn the_list_of_a_group_finds_the_way_only_where_nobody_plans_the_operational_read() {
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.investigations.bindings.get("target").is_some());
    let planned = &mut runtime.investigations.targets[0].schedules;
    let collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational };
    planned.push(FleetSchedule { id: "operational".into(), collection, ..planned[0].clone() });
    runtime.investigations.bindings.invalidate("target");
    runtime.fixture.backend.shared = Some(list(15, &["b"]));
    runtime.baseline_again().await;
    assert!(runtime.investigations.bindings.get("target").is_none());
}
