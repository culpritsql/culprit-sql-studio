//! Recorded acquisition accounting. Manifest clocks measure the reader, independently
//! of the history observed by that reader or the work of retrieving an archive.

use crate::{
    CollectedEvidenceMetrics, CollectionManifest, CollectionStatus, EvidenceGap,
    capture_history::{RecordedRead, SavedCapture},
    read_metrics::{NativeSummary, NativeWork, ReadWorkMetrics, ReadWorkSummary},
    source_observation::CollectionSource,
};
use culprit_model::{
    CaptureIdentity, Digest, EngineId, OriginalDigest, Result,
    error_detail::DeliveryProblem,
    i18n::ReportText,
    reports::source_overhead::{SourceConnectionExplanation, SourceNativeIntervalExplanation},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The caller authenticates this metadata. Collector acquisition clocks never describe the native history window.
/// Missing query totals and metrics remain unknown; tracked template tasks are not a replacement for either.
#[derive(Clone, Debug)]
pub struct SourceOverheadEvidence<Source, Native> {
    pub capture: CaptureIdentity,
    pub engine: Option<EngineId>,
    pub source: Option<Source>,
    pub status: CollectionStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub source_queries: Option<u32>,
    pub read_metrics: Option<ReadWorkMetrics<Native>>,
}

impl<Native: NativeWork> SourceOverheadEvidence<Native::Source, Native> {
    /// An unfinished manifest's initial query count is a placeholder, not a measured zero.
    pub fn from_manifest<Request, Investigation>(
        manifest: &CollectionManifest<Request, Investigation, Native::Source, ReadWorkMetrics<Native>>,
    ) -> Self
    where
        Native::Source: CollectionSource + Clone,
        Native: Clone,
    {
        Self {
            capture: manifest.capture.clone(),
            engine: manifest.description.as_ref().map(|source| source.target_partition().0.engine()),
            source: manifest.description.clone(),
            status: manifest.status.clone(),
            started_at: manifest.started_at.clone(),
            finished_at: manifest.finished_at.clone(),
            source_queries: manifest.finished_at.as_ref().map(|_| manifest.source_queries),
            read_metrics: manifest.read_metrics.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(bound(deserialize = "Summary: Deserialize<'de>"))]
pub struct SourceOverheadCaptureSummary<Summary> {
    pub capture: CaptureIdentity,
    #[serde(deserialize_with = "crate::required_nullable")]
    pub engine: Option<EngineId>,
    pub status: CollectionStatus,
    pub started_at: String,
    #[serde(deserialize_with = "crate::required_nullable")]
    pub finished_at: Option<String>,
    #[serde(deserialize_with = "crate::required_nullable")]
    pub source_queries: Option<u32>,
    #[serde(deserialize_with = "crate::required_nullable")]
    pub read_metrics: Option<ReadWorkSummary<Summary>>,
}
impl<Native: NativeWork> SourceOverheadEvidence<Native::Source, Native> {
    /// A finished capture names its engine. A missing engine on any other status stays unknown.
    pub fn require_established_owner(&self) -> culprit_model::error::Result<()> {
        require_established_owner(self.engine.as_ref(), &self.status)
    }

    pub fn summary(&self) -> culprit_model::error::Result<SourceOverheadCaptureSummary<Native::Summary>> {
        let summary = SourceOverheadCaptureSummary {
            capture: self.capture.clone(),
            engine: self.engine.clone(),
            status: self.status.clone(),
            started_at: self.started_at.clone(),
            finished_at: self.finished_at.clone(),
            source_queries: self.source_queries,
            read_metrics: self
                .read_metrics
                .as_ref()
                .map(|metrics| metrics.summary(self.source.as_ref()))
                .transpose()?,
        };
        if !summary.is_valid() {
            return Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
        }
        Ok(summary)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SourceOverheadReport<Summary> {
    pub connection_work: Option<SourceConnectionExplanation>,
    /// Numerical measurements occur once. SQL previews are withheld; authentication does not establish safe text.
    pub evidence: SourceOverheadCaptureSummary<Summary>,
    /// Indices into evidence.read_metrics.templates, ordered by descending client elapsed time, then template SHA.
    pub template_order: Vec<u32>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub native_interval: Option<SourceNativeIntervalExplanation>,
}

/// This metadata-only archive read has no selected native rows or payload recovery. Its metrics describe archive I/O.
#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedSourceOverheadAnalysis<Summary> {
    pub range_id: String,
    pub recovery_manifest_sha256: OriginalDigest,
    pub capture_manifest_sha256: OriginalDigest,
    pub read_gaps: Vec<EvidenceGap>,
    pub metrics: CollectedEvidenceMetrics,
    pub report: SourceOverheadReport<Summary>,
}

impl<Summary: NativeSummary> SourceOverheadCaptureSummary<Summary> {
    /// A finished capture names its engine. A missing engine on any other status stays unknown.
    pub fn require_established_owner(&self) -> culprit_model::error::Result<()> {
        require_established_owner(self.engine.as_ref(), &self.status)
    }

    pub fn is_valid(&self) -> bool {
        let until = self.finished_at.as_deref().unwrap_or(&self.started_at);
        let Some(bounds) = culprit_model::time::ObservationBounds::new(&self.started_at, until) else { return false };
        self.started_at.len() <= 64
            && until.len() <= 64
            && (self.status != CollectionStatus::Complete || self.finished_at.is_some())
            && (self.source_queries.is_none() || self.finished_at.is_some())
            && self.read_metrics.as_ref().is_none_or(|metrics| {
                metrics.is_valid()
                    && metrics.connection_work.as_ref().is_none_or(|work| {
                        work.attempts.iter().flat_map(|attempt| &attempt.phases).all(|phase| {
                            bounds.contains(&phase.client_started_at)
                                && phase.client_finished_at.as_ref().is_none_or(|at| bounds.contains(at))
                        })
                    })
            })
    }
}

fn require_established_owner(engine: Option<&EngineId>, status: &CollectionStatus) -> culprit_model::error::Result<()> {
    if engine.is_none() && matches!(status, CollectionStatus::Complete) {
        Err(culprit_model::error_detail::DeliveryProblem::InvalidContract.error())
    } else {
        Ok(())
    }
}

pub const MAX_RECORDED_SOURCE_ACQUISITIONS: usize = 32;
const MAX_SAVED_SUMMARY_BYTES: usize = 128 * 1024;
const FINGERPRINT_DOMAIN: &str = "culprit-sanitized-source-acquisition-v1";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SourceAcquisitionSeal {
    Sealed,
    Provisional,
}

#[derive(Serialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CapturedSourceAcquisition<Summary> {
    pub manifest_sha256: OriginalDigest,
    pub seal: SourceAcquisitionSeal,
    pub summary: SourceOverheadCaptureSummary<Summary>,
    /// Saved-body consistency only. Public metadata cannot restore original native proof.
    pub fingerprint: OriginalDigest,
}
impl<Summary: NativeSummary + Serialize> CapturedSourceAcquisition<Summary> {
    /// The caller must authenticate the exact original manifest bytes and journal association first.
    pub fn captured(
        manifest_sha256: impl Into<OriginalDigest>,
        seal: SourceAcquisitionSeal,
        summary: SourceOverheadCaptureSummary<Summary>,
    ) -> Result<Self> {
        let fingerprint = OriginalDigest::default();
        let mut value = Self { manifest_sha256: manifest_sha256.into(), seal, summary, fingerprint };
        if !value.has_valid_body() {
            return Err(invalid());
        }
        value.fingerprint = value.expected_fingerprint()?.into();
        value.is_valid().then_some(value).ok_or_else(invalid)
    }
    pub fn is_valid(&self) -> bool {
        self.has_valid_body()
            && (self.are_digests_withheld()
                || self.fingerprint.is_valid()
                    && self.expected_fingerprint().is_ok_and(|expected| expected == self.fingerprint))
    }
    /// The copy of a reader without the originals has neither of the two digests.
    fn are_digests_withheld(&self) -> bool {
        self.manifest_sha256.is_withheld() && self.fingerprint.is_withheld()
    }
    fn has_valid_body(&self) -> bool {
        (self.manifest_sha256.is_valid() || self.are_digests_withheld())
            && self.summary.capture.is_valid()
            && self.summary.is_valid()
            && (self.seal != SourceAcquisitionSeal::Sealed || self.summary.finished_at.is_some())
            && culprit_model::serialization::json_size(self, MAX_SAVED_SUMMARY_BYTES).is_ok()
    }
    pub fn is_saveable(&self) -> bool {
        self.seal == SourceAcquisitionSeal::Sealed && self.is_valid()
    }
    fn expected_fingerprint(&self) -> Result<String> {
        Digest::json(&(FINGERPRINT_DOMAIN, &self.manifest_sha256, self.seal, &self.summary))
            .map(Digest::into_string)
            .map_err(|_| invalid())
    }
}

impl<Summary: NativeSummary + Serialize + PartialEq> SavedCapture for CapturedSourceAcquisition<Summary> {
    const HISTORY_LIMIT: usize = MAX_RECORDED_SOURCE_ACQUISITIONS;

    fn capture_identity(&self) -> &CaptureIdentity {
        &self.summary.capture
    }

    fn validate_saved(&self) -> Result<()> {
        self.is_saveable().then_some(()).ok_or_else(invalid)
    }
}

pub type RecordedSourceAcquisition<Summary> = RecordedRead<CapturedSourceAcquisition<Summary>>;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum HistoricalSourceOverhead<Summary> {
    Available {
        manifest_sha256: OriginalDigest,
        report: Box<SourceOverheadReport<Summary>>,
    },
    Unavailable {
        #[ts(as = "String")]
        reason: ReportText,
    },
}
fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

impl<'de, Summary: serde::de::DeserializeOwned + Serialize> Deserialize<'de> for CapturedSourceAcquisition<Summary> {
    fn deserialize<D: serde::Deserializer<'de>>(reader: D) -> std::result::Result<Self, D::Error> {
        // Reject hidden fields at every nested curated boundary instead of discarding their private payloads.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire<Summary> {
            manifest_sha256: OriginalDigest,
            seal: SourceAcquisitionSeal,
            summary: SourceOverheadCaptureSummary<Summary>,
            fingerprint: OriginalDigest,
        }
        let value = serde_json::Value::deserialize(reader)?;
        let wire: Wire<Summary> = Wire::deserialize(&value).map_err(serde::de::Error::custom)?;
        let original = Self {
            manifest_sha256: wire.manifest_sha256,
            seal: wire.seal,
            summary: wire.summary,
            fingerprint: wire.fingerprint,
        };
        if serde_json::to_value(&original).map_err(serde::de::Error::custom)? != value {
            return Err(serde::de::Error::custom("noncanonical source acquisition summary"));
        }
        Ok(original)
    }
}
