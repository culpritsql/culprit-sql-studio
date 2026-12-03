//! A position refers to one operator-bound, ordered stream of append-only file segments.
//! Paths and file contents stay local. Capture time does not establish a native event time.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct FileFeedPosition {
    #[ts(type = "number")]
    pub segment: u64,
    pub file_id: String,
    #[ts(type = "number")]
    pub offset: u64,
    /// Fingerprint of the bytes immediately preceding this complete-record boundary.
    pub anchor: String,
    /// The rotation inventory declared this segment closed and the reader reached its exact EOF.
    pub sealed: bool,
}

impl FileFeedPosition {
    pub fn is_valid(&self) -> bool {
        const MAX_EXACT_JSON_INTEGER: u64 = (1 << 53) - 1;
        self.segment <= MAX_EXACT_JSON_INTEGER
            && self.offset <= MAX_EXACT_JSON_INTEGER
            && valid_digest(&self.file_id)
            && valid_digest(&self.anchor)
            && (self.offset != 0 || self.anchor == digest(&[]))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct FileFeedRange {
    /// Digest of the source assignment. It never contains a local path.
    pub feed_id: String,
    pub previous: Option<FileFeedPosition>,
    pub end: FileFeedPosition,
}

impl FileFeedRange {
    pub fn source_id(&self) -> String {
        format!("file-feed-{}", self.feed_id)
    }

    pub fn bytes_read(&self) -> Option<u64> {
        if !valid_digest(&self.feed_id) || !self.end.is_valid() {
            return None;
        }
        let Some(previous) = &self.previous else {
            return (self.end.segment == 0).then_some(self.end.offset);
        };
        if !previous.is_valid() {
            return None;
        }
        if previous.segment == self.end.segment {
            if previous.file_id != self.end.file_id
                || previous.sealed && previous != &self.end
                || previous.offset == self.end.offset && previous.anchor != self.end.anchor
            {
                return None;
            }
            return self.end.offset.checked_sub(previous.offset);
        }
        (previous.sealed
            && previous.segment.checked_add(1) == Some(self.end.segment)
            && previous.file_id != self.end.file_id)
            .then_some(self.end.offset)
    }

    pub(super) fn covers(&self, snapshot: &StateSnapshotDescription) -> bool {
        snapshot.is_valid()
            && snapshot.sources.iter().all(|source| source.complete_scope)
            && self.bytes_read().is_some_and(|bytes| u64::from(snapshot.records) <= bytes)
    }
}
