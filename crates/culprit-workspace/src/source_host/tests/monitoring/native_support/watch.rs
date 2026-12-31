//! A collector that watches one real server as an installed one does: what is due, the question that it opens, the
//! analysis, and what a person then reads.

use super::*;
use culprit_core::WarehouseWindowReport;
use culprit_model::error::SourceRefusal;
use culprit_native_collector::collector::fleet::{FleetJournal, FleetRunner};
use culprit_protocol::{FleetCollectionEvent, OutboxLimits, collector_fleet::MIN_ACTIVITY_POLL_SECONDS};
use std::collections::BTreeSet;

/// More than any of these cases needs.
const MOST_READS: usize = 24;

pub(in crate::source_host::tests::monitoring) struct Watch<'a> {
    directory: &'a Path,
    config: CollectorConfig,
    workspace: Workspace,
    plan: Enrollment,
    outbox: Outbox,
    /// Opened once, as a process does it. Work that ends in the background can keep its file a little longer.
    journal: Option<FleetJournal>,
    /// The sources that this login or this server doesn't let the collector read.
    refused: Vec<&'static str>,
    /// Why, as the collector says it for each read.
    refusals: Vec<SourceRefusal>,
    synthesis: synthesis::NativeSynthesis,
    cancellation: &'a CancellationToken,
}

impl<'a> Watch<'a> {
    pub async fn start(
        directory: &'a Path,
        (config, workspace, plan): (CollectorConfig, Workspace, Enrollment),
        cancellation: &'a CancellationToken,
    ) -> Self {
        let path = directory.join("outbox");
        let mut outbox = Outbox::create(crate::capture_fixture_roster(), &path, OutboxLimits::default()).unwrap();
        let synthesis = synthesis::NativeSynthesis::install(&mut outbox, &workspace, cancellation).await.unwrap();
        let (journal, refused, refusals) = (None, vec![], vec![]);
        Self { directory, config, workspace, plan, outbox, journal, refused, refusals, synthesis, cancellation }
    }

    /// The server refuses this source to the login, and the collector has to say which right is missing.
    pub fn may_not_read(&mut self, source: &'static str) {
        self.refused.push(source);
    }

    /// Why nothing was read, once for each read.
    pub fn refusals(&self) -> &[SourceRefusal] {
        &self.refusals
    }

    /// Read this source as often as a collector may, and not only every few minutes.
    pub fn every_minute(&mut self, source: &str) {
        let targets = &mut self.plan.inventory.as_mut().unwrap().targets;
        let schedules = targets.iter_mut().flat_map(|target| &mut target.schedules);
        for schedule in schedules.filter(|schedule| schedule.id == source) {
            schedule.every_seconds = MIN_ACTIVITY_POLL_SECONDS;
        }
    }

    /// Read everything that is due at first, and give back what was read. A question that the first read opens comes
    /// before what can wait. `meanwhile` happens after the first read. It can't be a second run of the collector, because
    /// one that starts again asks nothing before its next poll says which database it reaches.
    pub async fn read_everything(&mut self, meanwhile: impl Future<Output = ()>) -> Vec<String> {
        let targets = &self.plan.inventory.as_ref().unwrap().targets;
        let due: BTreeSet<_> = targets.iter().flat_map(|target| &target.schedules).map(|one| one.id.clone()).collect();
        let is_done = |read: &[String]| due.iter().all(|source| read.contains(source));
        self.read_until(is_done, meanwhile).await
    }

    /// Read so many times, whatever is due next.
    pub async fn read(&mut self, times: usize) -> Vec<String> {
        self.read_until(|read| read.len() == times, async {}).await
    }

    /// Each read has to get to its end, unless the login lacks the right for it.
    async fn read_until(
        &mut self,
        is_done: impl Fn(&[String]) -> bool,
        meanwhile: impl Future<Output = ()>,
    ) -> Vec<String> {
        let inventory = self.plan.inventory.as_ref().unwrap();
        let shard = &self.config.shard;
        if self.journal.is_none() {
            self.journal = Some(FleetJournal::open(&self.directory.join("fleet"), inventory, shard).await.unwrap());
        }
        let journal = self.journal.as_ref().unwrap();
        let backend = self.plan.backend(&self.workspace);
        let mut runner = FleetRunner::new(&backend, inventory, shard, journal, &mut self.outbox).unwrap();
        let mut read = vec![];
        let mut meanwhile = Some(meanwhile);
        while !is_done(&read) {
            assert!(read.len() < MOST_READS, "{read:?}");
            let mut last = None;
            let seen = |event: &FleetCollectionEvent| {
                read.push(event.schedule.clone());
                last = Some(event.clone());
                Ok(())
            };
            let result = clock::run_without_waiting(&mut runner, self.cancellation, 1, seen).await.unwrap();
            let last = last.expect("a read says how it ended");
            let is_refused = self.refused.contains(&last.schedule.as_str());
            let refusal = last.diagnostic.as_ref().and_then(|why| why.refusal.clone());
            assert_eq!(refusal.is_some(), is_refused, "{last:?}");
            self.refusals.extend(refusal);
            let expected = if is_refused { (1, 0, 1) } else { (1, 1, 0) };
            assert_eq!((result.attempts, result.complete, result.incomplete), expected, "{last:?}");
            if let Some(meanwhile) = meanwhile.take() {
                meanwhile.await;
            }
        }
        read
    }

    /// Analyse and archive all of it, and read every page about this connection.
    pub async fn told_about(mut self, connection: &str) -> Vec<WarehouseWindowReport> {
        let mut archive = archive::NativeArchive::create(self.directory, self.cancellation).await.unwrap();
        for target in &self.plan.inventory.as_ref().unwrap().targets {
            for schedule in &target.schedules {
                if self.refused.contains(&schedule.id.as_str()) {
                    archive.expect_refusal(&target.connection, schedule.collection.collection());
                }
            }
        }
        for entry in archive.ready(&self.outbox, self.cancellation).await.unwrap() {
            archive.capture(&self.outbox, &entry, self.cancellation).await.unwrap();
        }
        self.synthesis.drain(&mut self.outbox, &mut archive, self.cancellation).await.unwrap();
        let pages = archive.told_about(connection).await;
        let printed = product_read::printed(&pages);
        let hides_a_session = printed.contains("session ?") || printed.contains("Session ?");
        assert!(!hides_a_session, "the number of a session is no value from a query:\n{printed}");
        pages
    }
}
