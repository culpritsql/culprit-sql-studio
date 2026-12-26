//! PostgreSQL, YugabyteDB, MySQL and MariaDB have no history of their own, so their hours come from the counters that the
//! server keeps. An incident of them opens in the queue, and it goes on and ends there after the server was restarted.
use super::{
    statement_incidents::{analyzed_as, diagnose, follow, incidents_of},
    *,
};
use crate::collector::counted_hours::{Servers, history, recorded, servers};
use culprit_core::telemetry::{DiagnosticEpisode, SnapshotDataset};
use culprit_model::SharedResourceIdentity;
use culprit_protocol::{AnalyzedHour, DiagnosticLifecycle, DiagnosticRecoveryProof, RecordedHour};

/// What the analysis says about the next hour that it reads.
struct Says {
    queue: QueueAnalysis,
    next: Arc<Mutex<Option<RecordedHour>>>,
}

impl Synthesizer for Says {
    fn analyzer(&self) -> ComponentVersion {
        self.queue.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.queue.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        // The capture of an earlier incident waits too, and it has its turn before the hour.
        let read = TelemetryCollection::Snapshot(SnapshotDataset::StatementCounters);
        let is_read = input.primary().source().observation.collection() == read;
        let said = is_read.then(|| self.next.lock().unwrap().take()).flatten();
        let analyzed = said.map(|recorded| analyzed_as(input.primary(), recorded));
        let hours: Vec<AnalyzedHour> = analyzed.transpose()?.into_iter().collect();
        Ok(Synthesis { hours, ..self.queue.synthesize(input)? })
    }
}

struct Queue {
    outbox: Outbox,
    automatic: AutomaticSynthesis,
    next: Arc<Mutex<Option<RecordedHour>>>,
    _root: tempfile::TempDir,
}

impl Queue {
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let (_, mut outbox) = box_at(&root);
        let next = Arc::default();
        let queue = QueueAnalysis { seen: Arc::default(), cancel: None };
        let says = Says { queue, next: Arc::clone(&next) };
        let automatic = AutomaticSynthesis::new(Arc::new(says), CompletedCaptureBudget::default()).unwrap();
        install(&mut outbox, &automatic).await;
        Self { outbox, automatic, next, _root: root }
    }

    /// The incidents of the database after this server was read. The analysis says that the hour is one of `said`.
    async fn after(
        &mut self,
        servers: &Servers,
        (server, run): (&SharedResourceIdentity, &str),
        number: i64,
        (said, is_busy): (&SharedResourceIdentity, bool),
    ) -> Vec<DiagnosticEpisode> {
        let (source, row) = servers.read(server, run, number);
        captured_fixture(&mut self.outbox, source, vec![row]).await;
        *self.next.lock().unwrap() = Some(recorded(said, number, is_busy));
        while !matches!(turn(&self.outbox, &self.automatic).await, SynthesisTurn::Idle) {}
        assert!(self.next.lock().unwrap().is_none(), "the capture was analyzed");
        diagnose(&mut self.outbox).await;
        while follow(&mut self.outbox).await.unwrap() {}
        incidents_of(&self.outbox, &servers.database()).await
    }
}

#[tokio::test]
async fn an_incident_of_counters_goes_on_and_ends_after_the_server_was_restarted() {
    for servers in servers() {
        let (own, mut queue) = (&servers.own, Queue::new().await);
        let opened = queue.after(&servers, (own, "first start"), 0, (own, true)).await;
        let [before] = opened.as_slice() else { panic!("one incident on {}: {opened:#?}", own.engine) };
        assert_eq!(before.scope.population.history(), Some(&history(own)));
        let next = queue.after(&servers, (own, "second start"), 1, (own, true)).await;
        let [now] = next.as_slice() else { panic!("the same incident on {}: {next:#?}", own.engine) };
        assert_eq!((&now.id, &now.first, now.lifecycle), (&before.id, &before.first, DiagnosticLifecycle::Active));
        assert_ne!(now.latest.source_scope_id, before.latest.source_scope_id, "each capture names its run");

        for quiet in [2, 3] {
            assert_eq!(queue.after(&servers, (own, "second start"), quiet, (own, false)).await, next);
        }
        let ended = queue.after(&servers, (own, "third start"), 4, (own, false)).await;
        let [over] = ended.as_slice() else { panic!("it can still come back on {}", own.engine) };
        assert_eq!((&over.id, over.lifecycle), (&before.id, DiagnosticLifecycle::Resolved));
        assert!(matches!(over.recovery, Some(DiagnosticRecoveryProof::QuietHours { .. })));
    }
}

/// The other server answers at the same address and has a database of the same name. Even an analysis that takes its hour for
/// one of the first server changes nothing.
#[tokio::test]
async fn another_server_never_opens_continues_or_ends_an_incident_of_counters_in_the_queue() {
    for servers in servers() {
        let (own, other) = (&servers.own, &servers.other);
        let mut queue = Queue::new().await;
        assert_eq!(queue.after(&servers, (other, "first start"), 0, (own, true)).await, [], "{}", own.engine);

        let mut queue = Queue::new().await;
        let opened = queue.after(&servers, (own, "first start"), 0, (own, true)).await;
        assert_eq!(opened.len(), 1);
        assert_eq!(queue.after(&servers, (other, "first start"), 1, (own, true)).await, opened, "{}", own.engine);
        for quiet in 2..=6 {
            let now = queue.after(&servers, (other, "first start"), quiet, (own, false)).await;
            assert_eq!(now, opened, "{}", own.engine);
        }
        // Its own hour changes nothing either, because a statement that has to be corrected on both has one incident.
        assert_eq!(queue.after(&servers, (other, "first start"), 7, (other, true)).await, opened, "{}", own.engine);

        let mut queue = Queue::new().await;
        let its_own = queue.after(&servers, (other, "first start"), 0, (other, true)).await;
        let [incident] = its_own.as_slice() else { panic!("one incident on {}: {its_own:#?}", own.engine) };
        assert_eq!(incident.scope.population.history(), Some(&history(other)));
    }
}
