//! A restart while the archive has samples whose diagnoses never got there, on a queue without room for anything more.
//! The collector has to stay up, let its archive free room, restore the rest and only then read its databases again.

use super::full_queue::{complete_read, leave_a_kilobyte, refused_read, undiagnosed};
use super::shard::{self, Archive, Reads, Samples, Warehouse, everything_is_delivered, schedule};
use super::*;
use culprit_core::evidence::{NativeRange, settled_diagnostic_parent};
use culprit_native_collector::collector::capture::{CaptureAdmission, SourceFactory};
use culprit_native_collector::collector::delivery::{
    diagnostic_recovery::load_diagnostic_checkpoint,
    recovery::{RecoveryStore as _, stage_and_commit},
};
use culprit_protocol::ArchiveOutbox as _;
use std::collections::{BTreeMap, BTreeSet};
use tokio::time::Instant;

const DATABASES: [(&str, &str); 5] =
    [("one", "west"), ("two", "west"), ("three", "north"), ("four", "east"), ("five", "east")];
/// Of each database.
const SAMPLES: usize = 3;
/// They leave when the archive has them, and a read needs less than what they take.
const REFUSED_READS: usize = 12;
/// Longer than a silent archive takes to be noticed, and than every pause between two tries.
const HELD_BACK: Duration = Duration::from_secs(150);
/// A failed upload is tried again within five minutes.
const RESTORED_WITHIN: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Limit {
    Bytes,
    Captures,
    /// The last slots are owed to the records of reads that failed.
    Records,
}

/// What the archive has of the queue that starts.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Archived {
    /// Samples that this queue holds as well.
    Held,
    /// Samples of a volume that is lost.
    Lost,
    /// The last diagnoses of a volume that is lost.
    LostDiagnoses,
}

struct Database<'a>(&'a Reads, &'a str);

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for Database<'_> {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        crate::capture_fixture_roster()
    }
    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.0.answer(self.1, request)
    }
}

struct Restart {
    archive: Archive,
    config: CollectorConfig,
    log: Samples,
    local: OpenAdapters<Workspace>,
    runtime: CollectorRuntime,
    /// The samples from before the restart that have no diagnosis, and the incidents of those that have one.
    undiagnosed: Vec<String>,
    incidents: BTreeSet<String>,
    _root: tempfile::TempDir,
}

impl Restart {
    async fn new(archived: Archived, limit: Limit) -> Self {
        let (root, archive) = (tempfile::tempdir().unwrap(), Archive::default());
        let activity = schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
        let config = shard::config(root.path(), &DATABASES, &[activity]);
        let reads = Reads::recorded();
        let runtime = shard::runtime(&archive, move |database, request| reads.answer(database, request))
            .with_sink(Warehouse::at(root.path()).sink());
        let local = ConfiguredAdapters::new(&config, SourceMode::DeliveryOnly, &runtime)
            .unwrap()
            .open(RecoveryStart::Initialize)
            .await
            .unwrap();
        let log = Samples::default();
        let (undiagnosed, incidents) = (vec![], BTreeSet::new());
        let mut restart = Self { archive, config, log, local, runtime, undiagnosed, incidents, _root: root };
        if archived == Archived::LostDiagnoses {
            restart.during(tokio::time::sleep(Duration::from_secs(150))).await;
        } else {
            restart.samples_reach_only_the_archive().await;
        }
        restart.undiagnosed = restart.left().await;
        restart.incidents = restart.incidents().await;
        assert_eq!(restart.incidents.is_empty(), archived != Archived::LostDiagnoses);
        let samples = if archived == Archived::LostDiagnoses { 0 } else { SAMPLES * DATABASES.len() };
        assert!(restart.undiagnosed.len() >= samples);
        if archived != Archived::Held {
            std::fs::remove_dir_all(&restart.config.state).unwrap();
        }
        restart.fill(limit).await;
        restart
    }

    async fn during<T>(&self, script: impl Future<Output = T>) -> T {
        shard::during(&self.runtime, &self.config, &self.log, script).await
    }

    /// The process ended before it could diagnose any of them.
    async fn samples_reach_only_the_archive(&mut self) {
        let (reads, recovery) = (Reads::recorded(), &self.local.recovery);
        let (owner, _) = recovery.root().await.unwrap();
        let mut outbox = create_outbox(&self.config, &self.local.host, &owner.store_id);
        outbox.recover().await.unwrap();
        let fence = recovery.acquire().await.unwrap();
        outbox.begin_remote_epoch(&fence, owner.high_sequence).await.unwrap();
        let mut head = None;
        for (database, _) in [DATABASES; SAMPLES].concat() {
            let sample = complete_read(&mut outbox, database, &Database(&reads, database), activity()).await;
            let delivery = outbox.delivery();
            let prepared = delivery.prepare_archive(&sample.observation_id, self.local.contract.clone()).await.unwrap();
            let committed =
                stage_and_commit::<NativeRange>(&**recovery, &fence, head.as_deref(), &prepared).await.unwrap();
            delivery.mark_archived(&committed).await.unwrap();
            head = Some(committed.manifest().range_id.clone());
        }
    }

    /// The configuration lowers the limits to what the queue holds before the next start.
    async fn fill(&mut self, limit: Limit) {
        let state = self.config.state.join("outbox");
        let (owner, _) = self.local.recovery.root().await.unwrap();
        let mut outbox = if state.exists() {
            Outbox::open(self.local.host.capture_admission(), &state).unwrap()
        } else {
            create_outbox(&self.config, &self.local.host, &owner.store_id)
        };
        outbox.recover().await.unwrap();
        let fence = self.local.recovery.acquire().await.unwrap();
        outbox.begin_remote_epoch(&fence, owner.high_sequence).await.unwrap();
        for index in 0..REFUSED_READS {
            refused_read(&mut outbox, DATABASES[index % DATABASES.len()].0).await;
            if limit != Limit::Records {
                outbox.delivery().next_archive(1).await.unwrap();
            }
        }
        let held = outbox.status(1, None).await.unwrap();
        assert_eq!(held.connection_controls_pending > 0, limit == Limit::Records);
        drop(outbox);
        match limit {
            Limit::Bytes => leave_a_kilobyte(&self.config, held.charged_bytes),
            _ => self.config.limits.max_captures = held.captures + held.connection_controls_pending,
        }
    }

    /// What the archive has no diagnosis of.
    async fn left(&self) -> Vec<String> {
        let pending = self.local.recovery.pending_diagnostic_inputs(None, 128).await.unwrap();
        pending.ranges.into_iter().map(|range| range.capture.observation_id).collect()
    }

    /// More than once, so the schedule goes on.
    fn reads_every_database(&self) -> bool {
        let taken = self.log.taken.lock().unwrap();
        DATABASES.iter().all(|(database, _)| taken.get(*database).is_some_and(|samples| samples.len() > 1))
    }

    /// In the last diagnosis of every database.
    async fn incidents(&self) -> BTreeSet<String> {
        let recovery = &*self.local.recovery;
        let mut incidents = BTreeSet::new();
        for head in recovery.diagnostic_heads(None, 128).await.unwrap().heads {
            let last = load_diagnostic_checkpoint(recovery, &head).await.unwrap();
            incidents.extend(last.checkpoint().episodes.iter().map(|incident| incident.id.clone()));
        }
        incidents
    }

    async fn survives(self, archived: Archived, limit: Limit) {
        let case = format!("{archived:?}, {limit:?}");
        let expected = if limit == Limit::Bytes { OutboxProblem::BytesFull } else { OutboxProblem::CapturesFull };
        self.archive.takes_uploads(false);
        self.log.taken.lock().unwrap().clear();
        self.during(async {
            tokio::time::sleep(HELD_BACK).await;
            assert!(self.log.taken.lock().unwrap().is_empty(), "{case}: nothing may be read before all is restored");
            assert_eq!(self.left().await, self.undiagnosed, "{case}");
            let full = std::mem::take(&mut *self.log.full.lock().unwrap());
            assert!(!full.is_empty() && full.iter().all(|problem| *problem == expected), "{case}: {full:?}");

            self.archive.takes_uploads(true);
            let (back, mut left) = (Instant::now(), self.undiagnosed.len());
            while left > 0 || !self.reads_every_database() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let now = self.left().await.len();
                let read_again = !self.log.taken.lock().unwrap().is_empty();
                assert!(now <= left || read_again, "{case}: {now} are left after {left}");
                assert!(back.elapsed() < RESTORED_WITHIN, "{case}: {now} are left");
                left = now;
            }
            // The next reads are half a minute away.
            tokio::time::sleep(Duration::from_secs(30)).await;
        })
        .await;
        assert_eq!(undiagnosed(&self.config.state), 0, "{case}");
        everything_is_delivered(&self.runtime, &self.config, &self.log).await;

        let mut diagnoses = BTreeMap::<String, usize>::new();
        for range in self.local.recovery.committed_ranges().await.unwrap() {
            if let Some(parent) = settled_diagnostic_parent(&range.source) {
                *diagnoses.entry(parent.capture.observation_id.clone()).or_default() += 1;
            }
        }
        let mut samples = self.undiagnosed.clone();
        samples.extend(self.log.taken.lock().unwrap().values().flatten().map(|(_, sample)| sample.clone()));
        for sample in samples {
            assert_eq!(diagnoses.get(&sample), Some(&1), "{case}: one diagnosis of {sample}");
        }
        assert!(self.log.refused.lock().unwrap().is_empty(), "{case}");
        assert!(self.incidents().await.is_superset(&self.incidents), "{case}: every incident goes on");
    }
}

#[tokio::test(start_paused = true)]
async fn a_restart_without_free_bytes_diagnoses_what_the_archive_and_the_queue_both_have() {
    Restart::new(Archived::Held, Limit::Bytes).await.survives(Archived::Held, Limit::Bytes).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_without_a_free_slot_diagnoses_what_the_archive_and_the_queue_both_have() {
    Restart::new(Archived::Held, Limit::Captures).await.survives(Archived::Held, Limit::Captures).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_that_owes_records_diagnoses_what_the_archive_and_the_queue_both_have() {
    Restart::new(Archived::Held, Limit::Records).await.survives(Archived::Held, Limit::Records).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_without_free_bytes_restores_the_samples_that_only_the_archive_has() {
    Restart::new(Archived::Lost, Limit::Bytes).await.survives(Archived::Lost, Limit::Bytes).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_without_a_free_slot_restores_the_samples_that_only_the_archive_has() {
    Restart::new(Archived::Lost, Limit::Captures).await.survives(Archived::Lost, Limit::Captures).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_without_free_bytes_restores_the_last_diagnoses() {
    Restart::new(Archived::LostDiagnoses, Limit::Bytes).await.survives(Archived::LostDiagnoses, Limit::Bytes).await;
}
