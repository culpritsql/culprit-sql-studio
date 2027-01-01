//! Source-owned validation for durable range manifests.
use crate::{FileFeedPosition, FileFeedRange, TelemetryStream};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, valid_digest};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Native meaning is supplied by composition. The manifest's serialized form contains no domain tag.
pub trait RangeDomain: Clone + Send + Sync + 'static {
    type Source: Serialize + DeserializeOwned + Clone + std::fmt::Debug + PartialEq + Send + Sync;
    type Investigation: Serialize + DeserializeOwned + Clone + std::fmt::Debug + PartialEq + Send + Sync;
    type ReadMetrics: Serialize + DeserializeOwned + Clone + std::fmt::Debug + PartialEq + Send + Sync;

    fn streams(source: &Self::Source) -> &[TelemetryStream];
    fn source_is_complete(source: &Self::Source) -> bool;
    fn target(source: &Self::Source) -> Option<&crate::CollectionTarget>;
    fn logical_source_id(source: &Self::Source) -> Result<String>;
    fn captured_range(source: &Self::Source) -> Result<crate::CapturedRange>;
    fn validate_investigation(source: &Self::Source, investigation: &Self::Investigation) -> Result<()>;
    fn read_work_is_settled(metrics: &Self::ReadMetrics) -> bool;
    fn file_feed_advance(source: &Self::Source) -> Result<Option<StreamAdvance>>;
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamAdvance {
    pub stream_key: String,
    pub previous: Option<String>,
    pub next: String,
}
impl StreamAdvance {
    pub fn file_feed_key(feed_id: &str) -> Result<String> {
        if !valid_digest(feed_id) {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.file_feed_advance.feed_id"));
        }
        Ok(format!("file-feed/{feed_id}"))
    }

    pub fn from_file_range(range: &FileFeedRange) -> Result<Self> {
        if range.bytes_read().is_none() {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.file_feed_advance.range"));
        }
        let encode = |position: &FileFeedPosition| {
            serde_json::to_string(position).map_err(|_| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.file_feed_advance.position_serialize")
            })
        };
        Ok(Self {
            stream_key: Self::file_feed_key(&range.feed_id)?,
            previous: range.previous.as_ref().map(encode).transpose()?,
            next: encode(&range.end)?,
        })
    }

    pub fn is_file_feed(&self) -> bool {
        Self::feed_of_key(&self.stream_key).is_some()
    }

    /// The feed whose position has this key. `None` if it's the key of something else.
    pub fn feed_of_key(key: &str) -> Option<&str> {
        key.strip_prefix("file-feed/").filter(|feed| valid_digest(feed))
    }
}
