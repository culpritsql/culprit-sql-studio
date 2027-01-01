//! What an incident says from an answer that is opened in the archive again.
use super::{
    runtime::Runtime,
    source_reads::{group_conflicts, group_members, stopped_replicas},
};
use crate::collector::{
    diagnostics::analyze_pending,
    fleet::scheduler::Outcome,
    outbox::{
        CompletedCaptureBudget,
        tests::synthesis::automatic::{
            answers::{SeenIncidents, real_rules},
            later_history::reopen,
            turn,
        },
    },
    synthesis::{AutomaticSynthesis, SynthesisTurn},
};
use culprit_core::telemetry::{SourceReadQuestion, SourceReadStageState};
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use std::{fs, path::Path, sync::Arc};
use tokio_util::sync::CancellationToken;

/// The last file of a capture isn't the one that was saved any more.
fn damage(captures: &Path, id: &str) {
    let files = fs::read_dir(captures.join(id)).unwrap().map(|file| file.unwrap().path());
    let saved: Vec<_> = files.filter(|file| !file.ends_with("manifest.json")).collect();
    assert!(!saved.is_empty());
    for file in saved {
        let mut bytes = fs::read(&file).unwrap();
        bytes.push(b'x');
        fs::write(file, bytes).unwrap();
    }
}

/// Everything that waits for its analysis.
async fn analyze(runtime: &Runtime, analysis: &AutomaticSynthesis) {
    loop {
        match turn(&runtime.fixture.outbox, analysis).await {
            SynthesisTurn::Committed { lost: None, .. } | SynthesisTurn::NothingNew { .. } => {}
            SynthesisTurn::Idle => return,
            other => panic!("{other:?}"),
        }
    }
}

/// The incident that asked, from the capture with its answer. The capture from which the question came can be damaged by then.
async fn told(question: MysqlQuestion, has_its_start: bool) -> String {
    let mut fixture = match question {
        MysqlQuestion::GroupMemberLog => Box::pin(group_members::fixture()).await,
        MysqlQuestion::ReplicaWriters => Box::pin(stopped_replicas::fixture()).await,
        MysqlQuestion::ConflictLosers => Box::pin(group_conflicts::fixture()).await,
        MysqlQuestion::MetadataLockContext => unreachable!("its answer has as many rows as the queue"),
    };
    let seen = SeenIncidents::default();
    let analysis = AutomaticSynthesis::new(Arc::new(real_rules(&seen)), CompletedCaptureBudget::default()).unwrap();
    let queue = fixture._directory.path().join("outbox");
    fixture.outbox = reopen(fixture.outbox, &queue, &analysis).await;
    let mut runtime = Box::pin(Runtime::from_fixture(fixture)).await;
    assert!(runtime.enroll().await, "{question:?}");
    Box::pin(analyze(&runtime, &analysis)).await;
    let job = runtime.take_focus().await;
    let result = Box::pin(runtime.execute(&job)).await;
    let Outcome::FocusedComplete { result: found } = &result.outcome else { panic!("{question:?} has no answer") };
    let answered = found.capture.clone();
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    if !has_its_start {
        let [revision] = runtime.revisions(&answered).await.try_into().unwrap();
        let stage = revision.episode.source_reads.get(SourceReadQuestion::Mysql(question)).expect("it asked");
        let SourceReadStageState::Answered { answer } = &stage.state else { panic!("{:?}", stage.state) };
        damage(&queue.join("captures"), &answer.basis().capture.observation_id);
    }
    seen.lock().unwrap().clear();
    Box::pin(analyze(&runtime, &analysis)).await;
    let seen = seen.lock().unwrap();
    let (incidents, ..) = seen.last().unwrap_or_else(|| panic!("nobody analyzed the answer to {question:?}"));
    serde_json::to_string(incidents).unwrap()
}

#[tokio::test]
async fn an_answer_of_mysql_says_the_same_when_it_is_opened_in_the_archive() {
    for (question, sentence, named) in [
        (MysqlQuestion::GroupMemberLog, "incident.mysql.group.log.unreachable_first", "2020-01-01T12:01:05"),
        (MysqlQuestion::ReplicaWriters, "incident.mysql.replica_writers.logins", "import"),
        (MysqlQuestion::ConflictLosers, "incident.mysql.conflict_losers.refused", "import"),
    ] {
        for has_its_start in [true, false] {
            let told = told(question, has_its_start).await;
            assert!(told.contains(sentence) && told.contains(named), "{question:?}, {has_its_start}: {told}");
        }
    }
}
