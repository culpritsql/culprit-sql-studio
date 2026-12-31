//! One log rotation and the route that may publish it, shared with the tests of a real host.
use super::*;
pub use crate::collector::analytical::test_support::CurrentRoute;
use crate::collector::{
    capture::{CollectionAdmissionWindow, ReadAdmission},
    outbox::Outbox,
};
use culprit_model::identity::NativeIdentity;
use culprit_protocol::{CollectionStatus, FileFeedPosition, OutboxLimits};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

pub struct Workers;

impl SourceWorkers for Workers {
    async fn run<T, W>(&self, work: W) -> Result<T>
    where
        T: Send + 'static,
        W: FnOnce() -> Result<T> + Send + 'static,
    {
        tokio::task::spawn_blocking(work).await.unwrap()
    }
}

impl SourcePublication for CurrentRoute {
    fn recheck(&self) -> Result<()> {
        Ok(())
    }
}

/// A PostgreSQL log rotation with one enrolled feed.
pub struct Fixture {
    pub dir: TempDir,
    pub feed: BoundFeed,
    pub request: CollectionRequest,
    pub epoch: String,
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new()
    }
}

impl Fixture {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let resource = SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::POSTGRES,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("system-identifier"),
            native: NativeIdentity::new("member"),
        };
        let request = CollectionRequest {
            subject: CollectionSubject::Shared { resource: resource.clone() },
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::NativeFailures),
            budget: CollectionBudget::default(),
        };
        let config = FileFeedConfig {
            target: "primary".into(),
            stream: "server-log".into(),
            inventory: dir.path().join("rotation.json"),
            decoder: Decoder::named(&culprit_portable_roster::engine_ids::POSTGRES, "json").unwrap(),
        };
        let feed = BoundFeed {
            config,
            resource,
            route: SavedSource {
                id: "postgres".into(),
                generation: crate::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION.into(),
                engine: culprit_portable_roster::engine_ids::POSTGRES,
                revision: digest(b"saved-route"),
            },
            id: digest(b"file-feed"),
        };
        Self { dir, feed, request, epoch: "2026-11-28T01:00:00Z".into() }
    }
    pub fn inventory(&self, segments: &[(u32, &str, Option<u64>)]) {
        let entries = segments.iter().map(|(sequence, file, length)| {
            json!({"sequence": sequence, "file": file, "epoch": self.epoch, "sealed_bytes": length})
        }).collect::<Vec<_>>();
        let value = json!({"stream": self.feed.config.stream, "resource": self.feed.resource, "decoder": self.feed.config.decoder, "segments": entries});
        fs::write(&self.feed.config.inventory, serde_json::to_vec(&value).unwrap()).unwrap();
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    pub async fn capture(&self, outbox: &mut Outbox) -> Result<CollectionManifest> {
        let admission = FleetSourceAdmission {
            start: ReadAdmission::granted(CollectionAdmissionWindow::new(
                tokio::time::Instant::now(),
                &self.request.budget,
            )?),
            route_revision: Some(self.feed.route.revision.clone()),
            investigation: None,
            profile: None,
            definitions: None,
            statements: None,
            when_busy: Default::default(),
        };
        let mut work = SourceWorkState::NotStarted;
        self.feed
            .capture(
                &Workers,
                "route",
                &self.request,
                outbox,
                &CancellationToken::new(),
                &admission,
                &mut work,
                CurrentRoute,
            )
            .await
            .map(|result| result.manifest)
    }
    /// Read the next page without reserving or publishing a capture.
    pub fn read(&self) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
        segments::read(&self.feed, None, limits(&self.request.budget))
    }
    pub async fn outbox(&self) -> Outbox {
        let mut outbox = Outbox::create(
            crate::collector::capture::test_capture_admission(),
            &self.path("outbox"),
            OutboxLimits::default(),
        )
        .unwrap();
        outbox.recover().await.unwrap();
        outbox
    }
}

/// The error is long over, so it opens no incident.
pub fn line(code: &str) -> String {
    line_at(code, "2026-11-28 02:00:00 UTC")
}

pub fn line_of_today(code: &str) -> String {
    line_at(code, &chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string())
}

fn line_at(code: &str, at: &str) -> String {
    format!(
        "{}\n",
        json!({"timestamp":at,"error_severity":"ERROR","pid":77,"state_code":code,
        "message":"private-canary","statement":"SELECT pay FROM staff WHERE name='private-canary'","detail":"private-canary"})
    )
}
pub fn position(manifest: &CollectionManifest) -> FileFeedPosition {
    assert_eq!(manifest.status, CollectionStatus::Complete);
    manifest.description.as_ref().unwrap().observation.file_feed_range().unwrap().end.clone()
}
