//! The form that a manifest has in its file.
//!
//! An investigation keeps the whole question, and the request beside it usually is that question. The file has a limit, so
//! it says the same thing only once.
use super::{CollectedFile, CollectionManifest, CollectionStatus, ReferenceCoverage};
use culprit_model::{CaptureIdentity, Result, error::StoppedRead};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned, de::Error as _};

/// How an investigation is saved beside the request that it led to.
pub trait SavedInvestigation<Request>: Sized {
    type Saved: Serialize + DeserializeOwned;

    /// Leaves out what the request says already.
    fn save(&self, request: &Request) -> Self::Saved;
    fn restore(saved: Self::Saved, request: &Request) -> Result<Self>;
}

/// A domain without investigations.
impl<Request> SavedInvestigation<Request> for () {
    type Saved = ();

    fn save(&self, _: &Request) {}

    fn restore((): (), _: &Request) -> Result<Self> {
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct ManifestFile<Request, Investigation, Description, ReadMetrics> {
    format_version: u32,
    capture: CaptureIdentity,
    started_at: String,
    finished_at: Option<String>,
    request: Request,
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    investigation: Option<Investigation>,
    description: Option<Description>,
    status: CollectionStatus,
    source_queries: u32,
    read_metrics: Option<ReadMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stopped_read: Option<StoppedRead>,
    directory_synced: bool,
    files: Vec<CollectedFile>,
    references: ReferenceCoverage,
}

impl<Request, Investigation, Description, ReadMetrics> Serialize
    for CollectionManifest<Request, Investigation, Description, ReadMetrics>
where
    Request: Serialize,
    Investigation: SavedInvestigation<Request>,
    Description: Serialize,
    ReadMetrics: Serialize,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let Self {
            format_version,
            capture,
            started_at,
            finished_at,
            request,
            investigation,
            description,
            status,
            source_queries,
            read_metrics,
            stopped_read,
            directory_synced,
            files,
            references,
        } = self;
        ManifestFile {
            format_version: *format_version,
            capture: capture.clone(),
            started_at: started_at.clone(),
            finished_at: finished_at.clone(),
            request,
            investigation: investigation.as_ref().map(|investigation| investigation.save(request)),
            description: description.as_ref(),
            status: status.clone(),
            source_queries: *source_queries,
            read_metrics: read_metrics.as_ref(),
            stopped_read: stopped_read.clone(),
            directory_synced: *directory_synced,
            files: files.clone(),
            references: references.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de, Request, Investigation, Description, ReadMetrics> Deserialize<'de>
    for CollectionManifest<Request, Investigation, Description, ReadMetrics>
where
    Request: DeserializeOwned,
    Investigation: SavedInvestigation<Request>,
    Description: DeserializeOwned,
    ReadMetrics: DeserializeOwned,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let file = ManifestFile::<Request, Investigation::Saved, Description, ReadMetrics>::deserialize(deserializer)?;
        let restore = |saved| Investigation::restore(saved, &file.request);
        let investigation = file.investigation.map(restore).transpose();
        Ok(Self {
            investigation: investigation.map_err(|_| D::Error::custom("the request isn't what was investigated"))?,
            format_version: file.format_version,
            capture: file.capture,
            started_at: file.started_at,
            finished_at: file.finished_at,
            request: file.request,
            description: file.description,
            status: file.status,
            source_queries: file.source_queries,
            read_metrics: file.read_metrics,
            stopped_read: file.stopped_read,
            directory_synced: file.directory_synced,
            files: file.files,
            references: file.references,
        })
    }
}
