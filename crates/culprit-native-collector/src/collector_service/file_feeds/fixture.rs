//! One log rotation and the route that may publish it, shared with the tests of a real host.
use super::*;
pub use crate::collector::analytical::test_support::CurrentRoute;
use crate::collector::{
    capture::{CollectionAdmissionWindow, ReadAdmission},
    outbox::Outbox,
};
use culprit_model::identity::{NativeIdentity, SharedResourceKind};
use culprit_protocol::{CollectionStatus, FileFeedPosition, OutboxLimits};
use serde_json::json;
use std::{fs, path::PathBuf};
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
    /// What the server's last poll said, for a log in its folder.
    pub started_at: Option<UtcInstant>,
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
            files: LogFiles::Inventory(dir.path().join("rotation.json")),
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
        Self { dir, feed, request, epoch: "2026-11-28T01:00:00Z".into(), started_at: None }
    }
    /// The same server, whose log is read where the server writes it.
    pub fn in_folder(names: &str) -> Self {
        let mut fixture = Self::new();
        let path = fixture.path("log");
        fs::create_dir(&path).unwrap();
        fixture.feed.config.files = LogFiles::Folder(LogFolder { path, names: names.into() });
        fixture.started_at = UtcInstant::parse(&fixture.epoch).ok();
        fixture
    }
    /// The same folder, with the log that this server writes in this format.
    pub fn written_by(mut self, server: &SharedResourceIdentity, format: &str) -> Self {
        self.feed.config.decoder = Decoder::named(&server.engine, format).unwrap();
        self.feed.resource = server.clone();
        self
    }
    pub fn inventory(&self, segments: &[(u32, &str, Option<u64>)]) {
        let entries = segments.iter().map(|(sequence, file, length)| {
            json!({"sequence": sequence, "file": file, "epoch": self.epoch, "sealed_bytes": length})
        }).collect::<Vec<_>>();
        let value = json!({"stream": self.feed.config.stream, "resource": self.feed.resource, "decoder": self.feed.config.decoder, "segments": entries});
        fs::write(self.path("rotation.json"), serde_json::to_vec(&value).unwrap()).unwrap();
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
        let started_at = self.started_at.clone();
        let page = Page { connection: "route", request: &self.request, started_at, admission: &admission };
        self.feed
            .capture(&Workers, page, outbox, &CancellationToken::new(), &mut work, CurrentRoute)
            .await
            .map(|result| result.manifest)
    }
    /// Read the next page without reserving or publishing a capture.
    pub fn read(&self) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
        self.read_after(None)
    }
    /// The same from where an earlier read ended.
    pub fn read_after(
        &self,
        previous: Option<FileFeedPosition>,
    ) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
        segments::read(&self.feed, previous, self.started_at.clone(), &self.request.budget)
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

/// The server writes the time first.
pub fn line_at(code: &str, at: &str) -> String {
    let rest = json!({"error_severity":"ERROR","pid":77,"state_code":code,"message":"private-canary",
        "statement":"SELECT pay FROM staff WHERE name='private-canary'","detail":"private-canary"});
    format!("{{\"timestamp\":\"{at}\",{}\n", &rest.to_string()[1..])
}

/// A failed `INSERT` of about so many bytes.
pub fn long_line(bytes: usize) -> String {
    let rows = "('private-canary'),".repeat(bytes / 19);
    let statement = format!("INSERT INTO staff (name) VALUES {rows}('private-canary')");
    line("23505").replace("SELECT pay FROM staff WHERE name='private-canary'", &statement)
}

/// The number of failures, what was left out, and where the next read begins.
pub fn said(manifest: &CollectionManifest) -> (u64, UnreadFiles, FileFeedPosition) {
    let snapshot = manifest.description.as_ref().unwrap().observation.snapshot().unwrap();
    let [coverage] = snapshot.sources.as_slice() else { panic!("one log") };
    let left_out = match coverage.unread_log.as_deref() {
        None => UnreadFiles::default(),
        Some(UnreadLog::Files(files)) => files.clone(),
        Some(other) => panic!("{other:?}"),
    };
    (manifest.files[0].rows.into(), left_out, position(manifest))
}

pub fn position(manifest: &CollectionManifest) -> FileFeedPosition {
    assert_eq!(manifest.status, CollectionStatus::Complete);
    manifest.description.as_ref().unwrap().observation.file_feed_range().unwrap().end.clone()
}
