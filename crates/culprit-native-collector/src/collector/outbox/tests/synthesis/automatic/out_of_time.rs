//! An analysis that has no time to end. The limit says something about the machine and nothing about the sample, so it is
//! tried again after a while, a fixed number of times. The others don't wait for it.
use super::{failures::NewRules, *};
use crate::collector::outbox::ServiceRecords;
use culprit_collector::failing::Stage;
use culprit_model::{ErrorCode, error_detail::CollectionStop};
use std::{collections::BTreeSet, time::Duration};
use tokio::time::advance;

/// The samples for which there is no time.
pub(super) type Slow = Arc<Mutex<BTreeSet<String>>>;

struct Hurried {
    ordinary: QueueAnalysis,
    slow: Slow,
}
impl Synthesizer for Hurried {
    fn analyzer(&self) -> ComponentVersion {
        self.ordinary.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.ordinary.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        if self.slow.lock().unwrap().contains(&input.primary().original().capture.observation_id) {
            return Err(CollectionStop::TimedOut.error());
        }
        self.ordinary.synthesize(input)
    }
}

fn analysis(slow: &Slow) -> Hurried {
    Hurried { ordinary: QueueAnalysis { seen: Arc::default(), cancel: None }, slow: slow.clone() }
}

pub(super) fn hurried() -> (Slow, AutomaticSynthesis) {
    let slow = Slow::default();
    let analyzer = Arc::new(analysis(&slow));
    (slow, AutomaticSynthesis::new(analyzer, CompletedCaptureBudget::default()).unwrap())
}

pub(super) fn hurried_by_new_rules() -> (Slow, AutomaticSynthesis) {
    let slow = Slow::default();
    let analyzer = Arc::new(NewRules(analysis(&slow)));
    (slow, AutomaticSynthesis::new(analyzer, CompletedCaptureBudget::default()).unwrap())
}

/// A finished sample of this connection for whose analysis there is no time.
pub(super) async fn slow_one(outbox: &mut Outbox, connection: &str, slow: &Slow) -> String {
    let id = complete_for(outbox, connection).await.capture.observation_id;
    slow.lock().unwrap().insert(id.clone());
    id
}

pub(super) fn waits(turn: &SynthesisTurn) -> bool {
    matches!(turn, SynthesisTurn::Deferred { reason: SynthesisDeferral::LocalBudget })
}

pub(super) fn is_about(turn: &SynthesisTurn, id: &str) -> bool {
    matches!(turn, SynthesisTurn::Committed { primary, .. } if primary.capture.observation_id == id)
}

fn told(records: &ServiceRecords) -> Vec<(Stage, String, bool)> {
    let told = records.take_untold().into_iter();
    told.map(|work| (work.stage, work.piece.clone(), work.given_up)).collect()
}

pub(super) const MINUTE: Duration = Duration::from_secs(60);

#[tokio::test(start_paused = true)]
async fn the_analysis_is_made_later_and_the_others_dont_wait_for_it() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let (slow, automatic) = hurried();
    install(&mut outbox, &automatic).await;
    let late = slow_one(&mut outbox, "one", &slow).await;
    let next = complete_for(&mut outbox, "one").await.capture.observation_id;
    assert!(waits(&turn(&outbox, &automatic).await));
    assert!(is_about(&turn(&outbox, &automatic).await, &next), "the next sample of the same database goes on");
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Idle));

    // It isn't lost, it isn't called failed, and a restart doesn't begin with it.
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    install(&mut outbox, &automatic).await;
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Idle));
    let state = backlog(&outbox).await;
    assert_eq!((state.pending, state.failed, state.failure_watermark.total), (1, 0, 0));
    assert_eq!(state.oldest_pending.unwrap().primary.capture.observation_id, late);

    slow.lock().unwrap().clear();
    advance(MINUTE).await;
    assert!(is_about(&turn(&outbox, &automatic).await, &late));
    assert_eq!(outbox.status(10, None).await.unwrap().failed_work, []);
    assert_eq!(counts(&outbox).await, (0, 2, 2, 0));
}

#[tokio::test(start_paused = true)]
async fn after_its_last_try_the_analysis_is_given_up_and_everybody_can_see_which_one() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let (slow, automatic) = hurried();
    install(&mut outbox, &automatic).await;
    let late = slow_one(&mut outbox, "one", &slow).await;
    for minutes in [1, 2, 4, 8, 8] {
        assert!(waits(&turn(&outbox, &automatic).await));
        let other = complete_for(&mut outbox, "two").await.capture.observation_id;
        assert!(is_about(&turn(&outbox, &automatic).await, &other));
        advance(MINUTE * minutes - Duration::from_secs(1)).await;
        assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Idle), "not before {minutes} minutes");
        advance(Duration::from_secs(1)).await;
    }
    assert_eq!(told(outbox.records()), [(Stage::Synthesis, late.clone(), false)], "the log has the first failure");
    let ended = turn(&outbox, &automatic).await;
    let SynthesisTurn::Failed { primary, code, rule } = ended else { panic!("the last try: {ended:?}") };
    assert_eq!((&primary.capture.observation_id, code), (&late, ErrorCode::Timeout));
    assert_eq!(rule, "synthesis.out_of_time");
    assert_eq!(told(outbox.records()), [(Stage::Synthesis, late.clone(), true)], "and the end");
    let [stage] = <[_; 1]>::try_from(outbox.status(10, None).await.unwrap().failed_work).unwrap();
    assert_eq!((stage.stage.as_str(), stage.resting, stage.given_up_today), ("synthesis", 0, 1));
    assert_eq!(stage.example.unwrap().piece, late);
    let state = backlog(&outbox).await;
    assert_eq!((state.pending, state.failure_watermark.total), (0, 1));
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Idle));
    assert_eq!(counts(&outbox).await, (0, 6, 5, 0));
}

/// Then nothing is wrong with any of the samples.
#[tokio::test(start_paused = true)]
async fn a_machine_without_time_for_any_analysis_gives_up_none() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let (slow, automatic) = hurried();
    install(&mut outbox, &automatic).await;
    let mut late = BTreeSet::new();
    for connection in ["one", "two", "three"] {
        late.insert(slow_one(&mut outbox, connection, &slow).await);
    }
    for _ in 0..120 {
        if !outbox.records().stage_waits(Stage::Synthesis) {
            let turn = turn(&outbox, &automatic).await;
            assert!(waits(&turn) || matches!(turn, SynthesisTurn::Idle), "{turn:?}");
        }
        advance(MINUTE).await;
    }
    assert_eq!(backlog(&outbox).await.pending, 3);
    slow.lock().unwrap().clear();
    let mut done = BTreeSet::new();
    for _ in 0..20 {
        advance(MINUTE).await;
        while let SynthesisTurn::Committed { primary, .. } = turn(&outbox, &automatic).await {
            done.insert(primary.capture.observation_id);
        }
    }
    assert_eq!(done, late);
    assert_eq!(backlog(&outbox).await.failure_watermark.total, 0);
}
