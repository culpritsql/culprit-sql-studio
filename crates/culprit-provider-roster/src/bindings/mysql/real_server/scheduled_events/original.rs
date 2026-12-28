//! Jobs-specific original capture composition over the production Outbox and existing native factory.

use culprit_mysql_knowledge::jobs::MysqlEventCatalogLayout;

use super::*;
use culprit_model::{error::Result, error_detail::CollectionStop, plan::digest};
use culprit_native_collector::collector::capture::collect;
use culprit_protocol::{CollectionStatus, SourceShutdown};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

const MAX_MANIFEST_BYTES: usize = 128 * 1024;
pub(super) struct Original {
    pub manifest: Box<CollectionManifest>,
    pub error: Option<culprit_model::error::ErrorCode>,
    output: PathBuf,
    manifest_sha256: String,
}
pub(super) async fn take(
    factory: &Factory,
    outbox: &mut Outbox,
    gate: &SourceGate,
    cancellation: &CancellationToken,
) -> Result<Original> {
    if cancellation.is_cancelled() {
        return Err(CollectionStop::Cancelled.error());
    }
    let request = request();
    let mut lease = outbox.reserve("owned-scheduled-event-catalog", &request).await?;
    let identity = lease.identity().clone();
    let output = lease.directory().to_owned();
    let result =
        Box::pin(collect(gate, factory, request, &output, identity.clone(), cancellation, Some(&mut lease))).await;
    let error = result.as_ref().err().map(|error| error.code);
    let shutdown = factory.0.source_shutdown();
    let commit = lease.finish().await;
    if shutdown != SourceShutdown::Quiescent {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    commit?;
    if let Err(error) = result
        && (error.code != culprit_model::error::ErrorCode::PermissionDenied || error.detail.is_some())
    {
        return Err(error);
    }
    // Retain the actual failed manifest; a native access denial is never converted to empty success.
    let bytes = read_bounded(&output.join("manifest.json"), MAX_MANIFEST_BYTES)?;
    let original: Box<CollectionManifest> = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if original.capture != identity || identity.revision.is_none() {
        return Err(invalid());
    }
    let manifest = if error.is_none() {
        if original.status != CollectionStatus::Complete {
            return Err(invalid());
        }
        Box::new(outbox.verify(&identity.observation_id).await?)
    } else {
        original
    };
    let metrics = manifest.read_metrics.as_ref().ok_or_else(invalid)?;
    if !metrics.is_valid()
        || metrics.has_unconfirmed_work()
        || metrics.active_tasks != 0
        || metrics.untracked_tasks != 0
        || metrics.templates.iter().map(|query| query.completed_tasks).sum::<u32>() != manifest.source_queries
        || manifest.source_queries > SOURCE_QUERIES
    {
        return Err(invalid());
    }
    Ok(Original { manifest, error, output, manifest_sha256: digest(&bytes) })
}
impl Original {
    pub(super) fn require_root_rows(&self, rows: u32) -> Result<()> {
        let source = self.manifest.description.as_ref().ok_or_else(invalid)?;
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::MysqlEventsScope {
                    metadata,
                })),
        } = &source.observation
        else {
            return Err(invalid());
        };
        if self.error.is_some()
            || self.manifest.status != CollectionStatus::Complete
            || snapshot.records != rows
            || metadata.source_context(source, snapshot).is_none()
            || !metadata.database_event_visibility
            || metadata.layout != MysqlEventCatalogLayout::Available
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(super) async fn verify(&self, outbox: &mut Outbox) -> Result<()> {
        self.verify_original()?;
        let verified = outbox.verify(&self.manifest.capture.observation_id).await?;
        if serde_json::to_value(verified).map_err(|_| invalid())?
            != serde_json::to_value(&self.manifest).map_err(|_| invalid())?
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(super) fn verify_original(&self) -> Result<()> {
        if digest(&read_bounded(&self.output.join("manifest.json"), MAX_MANIFEST_BYTES)?) != self.manifest_sha256 {
            return Err(invalid());
        }
        Ok(())
    }
    pub(super) fn replay(&self) -> capture::Capture {
        capture::read_capture(self.manifest.as_ref().clone(), &request().budget, &self.output)
    }
}
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path).map_err(|_| invalid())?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|_| invalid())?;
    (bytes.len() <= limit).then_some(bytes).ok_or_else(invalid)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
