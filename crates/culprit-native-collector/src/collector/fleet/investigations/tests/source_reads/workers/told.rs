//! What a reader learns about a question that a busy server puts off: each thing once, however often the collector asks
//! and starts again.
use super::*;
use crate::collector::{
    diagnostics::record_investigation,
    fleet::investigations::tests::support::boxed,
    outbox::{
        CompletedCaptureBudget,
        tests::synthesis::automatic::{
            answers::{SeenIncidents, real_rules},
            install,
            later_history::reopen,
            turn,
        },
    },
    synthesis::{AutomaticSynthesis, Synthesis, SynthesisInput, SynthesisTurn, Synthesizer},
};
use culprit_model::ComponentVersion;
use culprit_protocol::ArchiveOutbox as _;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// The rules of the product, which can also fail.
struct Rules<S> {
    real: S,
    fail: Arc<AtomicBool>,
}
impl<S: Synthesizer> Synthesizer for Rules<S> {
    fn analyzer(&self) -> ComponentVersion {
        self.real.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.real.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> culprit_model::Result<Synthesis> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(CollectionStop::RowLimit.error());
        }
        self.real.synthesize(input)
    }
}

/// What a reader has before anybody asks: the first poll opened the incident, and the second one saw it again.
const POLLS: [(u64, Option<u64>); 2] = [(1, None), (2, Some(1))];

/// One incident that asks who has the workers, and what a reader got of it.
struct Asked {
    runtime: Runtime,
    incident: String,
    seen: SeenIncidents,
    fail: Arc<AtomicBool>,
    analysis: AutomaticSynthesis,
    /// The captures with the analyses that readers got.
    published: Vec<String>,
}
impl Asked {
    async fn new() -> Self {
        let mut fixture = fixture(false, true).await;
        fixture.inventory.targets[0].schedules[0].every_seconds = 24 * 60 * 60;
        let (seen, fail) = (SeenIncidents::default(), Arc::<AtomicBool>::default());
        let rules = Rules { real: real_rules(&seen), fail: fail.clone() };
        let analysis = AutomaticSynthesis::new(Arc::new(rules), CompletedCaptureBudget::default()).unwrap();
        let queue = fixture._directory.path().join("outbox");
        fixture.outbox = reopen(fixture.outbox, &queue, &analysis).await;
        let mut runtime = Runtime::from_fixture(fixture).await;
        assert!(runtime.enroll().await);
        let [incident] = owed(&runtime).await.try_into().expect("one incident");
        let mut asked = Self { runtime, incident: incident.id.clone(), seen, fail, analysis, published: Vec::new() };
        asked.analyze().await;
        assert_eq!(asked.told(), POLLS);
        asked
    }

    /// The step that the collector writes down before it opens a connection for the question.
    async fn begin(&mut self) {
        let [intent] = self.runtime.fixture.journal.focused_intents().await.unwrap().try_into().expect("one question");
        let begun =
            intent.record_attempt(None, SourceWorkState::NotStarted, DiagnosticInvestigationOutcome::Admitted).unwrap();
        assert!(record_investigation(&mut self.runtime.fixture.outbox, begun).await.unwrap());
        self.analyze().await;
    }

    /// The rest of this try.
    async fn end(&mut self, is_busy: bool) {
        self.runtime.fixture.backend.focus_failure = is_busy.then_some(CollectionStop::Pressure);
        let job = self.runtime.take_focus().await;
        let result = self.runtime.execute(&job).await;
        assert_eq!(result.event.status == CollectionStatus::Complete, !is_busy, "{:?}", result.event);
        self.runtime.finish(result.outcome).await;
        let policies = self.runtime.policies();
        let outbox = &mut self.runtime.fixture.outbox;
        let diagnosed = analyze_pending(outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
        assert_eq!(diagnosed, u32::from(!is_busy));
        self.runtime.reconcile().await;
        self.analyze().await;
    }

    /// Another process with the same disk.
    async fn restart(mut self) -> Self {
        let source = self.runtime.fixture.backend.activity.source.clone();
        self.runtime = super::super::recovery::restart(self.runtime, 0).await;
        let revision = &self.runtime.fixture.backend.revision;
        self.runtime.investigations.bindings.observe("target", &source, revision).unwrap();
        install(&mut self.runtime.fixture.outbox, &self.analysis).await;
        self
    }

    /// Everything that waits for its analysis.
    async fn analyze(&mut self) {
        loop {
            match turn(&self.runtime.fixture.outbox, &self.analysis).await {
                SynthesisTurn::Committed { output, queue_retired: true, lost: None, .. } => {
                    self.published.push(output.capture.observation_id);
                }
                SynthesisTurn::NothingNew { .. } => {}
                SynthesisTurn::Failed { .. } if self.fail.load(Ordering::SeqCst) => {}
                SynthesisTurn::Idle => return,
                other => panic!("{other:?}"),
            }
        }
    }

    /// The number of each published revision, and of the one that it says was published before it.
    fn told(&self) -> Vec<(u64, Option<u64>)> {
        let seen = self.seen.lock().unwrap();
        let entries = seen.iter().flat_map(|(incidents, ..)| incidents).map(|incident| &incident.entry);
        let entries = entries.filter(|entry| entry.episode_id == self.incident);
        entries.map(|entry| (entry.revision.get(), entry.previous_revision.map(|number| number.get()))).collect()
    }
}

/// A server that is busy twice and then answers.
async fn told_if_it_starts_again_after(restart_after: Option<usize>) -> (Vec<(u64, Option<u64>)>, usize) {
    let mut asked = boxed(Asked::new).await;
    let mut steps = 0;
    for is_busy in [true, true, false] {
        boxed(|| asked.begin()).await;
        steps += 1;
        if restart_after == Some(steps) {
            asked = boxed(|| asked.restart()).await;
        }
        boxed(|| asked.end(is_busy)).await;
        steps += 1;
        if restart_after == Some(steps) {
            asked = boxed(|| asked.restart()).await;
        }
    }
    let stored = asked.runtime.stored_revisions(&asked.incident).await;
    let numbers: Vec<_> = stored.iter().map(|revision| revision.episode.revision.get()).collect();
    assert!(numbers.iter().copied().eq(1..=stored.len() as u64), "the queue keeps every step: {numbers:?}");
    let news = stored.iter().filter(|revision| revision.episode.is_news());
    let news: Vec<_> = news.map(|revision| revision.episode.revision.get()).collect();
    let told = asked.told();
    assert_eq!(told.iter().map(|(number, _)| *number).collect::<Vec<_>>(), news, "{restart_after:?}");
    (told, stored.len())
}

#[tokio::test]
async fn a_busy_server_is_news_once_and_so_is_its_answer_however_often_the_collector_asks_and_starts_again() {
    let (told, stored) = boxed(|| told_if_it_starts_again_after(None)).await;
    let [polls @ .., (put_off, Some(2)), (answered, Some(before))] = told.as_slice() else { panic!("{told:?}") };
    assert_eq!(polls, POLLS);
    assert_eq!(before, put_off, "an answer names the last revision that a reader has, not the last step");
    assert!(answered - put_off > 3, "a second try began and ended between them: {told:?}");
    // Between the start of a try and its end, and between a step that nobody was told and the next news.
    for restart_after in [1, 3, 4] {
        let again = boxed(|| told_if_it_starts_again_after(Some(restart_after))).await;
        assert_eq!(again, (told.clone(), stored), "after step {restart_after}");
    }
}

/// What keeps the news of an incident from its readers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Loss {
    AnalysisFailed,
    /// On this disk, before the archive had it.
    Damaged,
    /// The archive has it, and delivery to the warehouse gave up.
    SetAside,
}

#[tokio::test]
async fn what_never_reached_a_reader_comes_with_the_next_step_although_that_says_nothing_new() {
    for loss in [Loss::AnalysisFailed, Loss::Damaged, Loss::SetAside] {
        let mut asked = boxed(Asked::new).await;
        boxed(|| asked.begin()).await;
        assert_eq!(asked.told(), POLLS, "that a question runs is no news");
        asked.fail.store(loss == Loss::AnalysisFailed, Ordering::SeqCst);
        boxed(|| asked.end(true)).await;
        asked.fail.store(false, Ordering::SeqCst);
        let last = asked.published.last().unwrap().clone();
        if loss == Loss::Damaged {
            let analysis = asked.runtime.fixture._directory.path().join("outbox/captures").join(&last);
            let rows = std::fs::read_dir(&analysis).unwrap().map(|file| file.unwrap().path());
            let rows = rows.filter(|file| file.extension().is_some_and(|kind| kind == "ndjson")).max().unwrap();
            let mut bytes = std::fs::read(&rows).unwrap();
            bytes.push(b'\n');
            std::fs::write(&rows, bytes).unwrap();
            asked.runtime.fixture.outbox.verify(&last).await.unwrap_err();
        } else if loss == Loss::SetAside {
            asked.runtime.fixture.outbox.delivery().note_set_aside(&last).await.unwrap();
        }
        let before = asked.told().len();
        boxed(|| asked.begin()).await;
        assert_eq!(asked.told().len(), before + 1, "{loss:?}");
        boxed(|| asked.end(true)).await;
        assert_eq!(asked.told().len(), before + 1, "{loss:?}: now a reader has it");
    }
}
