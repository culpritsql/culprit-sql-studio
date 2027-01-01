//! A position refers to one operator-bound, ordered stream of append-only file segments.
//! Paths and file contents stay local. Capture time does not establish a native event time.
use culprit_model::{coverage::StateSourceCoverage, plan::digest, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct FileFeedPosition {
    #[ts(type = "number")]
    pub segment: u64,
    pub file_id: String,
    #[ts(type = "number")]
    pub offset: u64,
    /// Fingerprint of the bytes immediately preceding this complete-record boundary.
    pub anchor: String,
    /// Nothing more comes from this segment. The reader reached its end, or the rest of it is gone.
    pub sealed: bool,
    /// The time of the first record, for a file that the reader found in a folder. The next file begins later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub began: Option<String>,
}

impl FileFeedPosition {
    pub fn is_valid(&self) -> bool {
        const MAX_EXACT_JSON_INTEGER: u64 = (1 << 53) - 1;
        self.segment <= MAX_EXACT_JSON_INTEGER
            && self.offset <= MAX_EXACT_JSON_INTEGER
            && valid_digest(&self.file_id)
            && valid_digest(&self.anchor)
            && (self.offset != 0 || self.anchor == digest(&[]))
            && self.began.as_deref().is_none_or(|time| !time.is_empty() && time.len() <= 64)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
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

    /// Whether a read of all of this range can have so many records, also if the server's folder had more than the range.
    pub fn was_read(&self, sources: &[StateSourceCoverage], records: u32) -> bool {
        sources.iter().all(|log| log.complete_scope || log.unread_log.is_some())
            && self.bytes_read().is_some_and(|bytes| u64::from(records) <= bytes)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::coverage::{UnreadFiles, UnreadLog};

    fn position(began: Option<&str>) -> FileFeedPosition {
        let (file_id, anchor) = (digest(b"file"), digest(b"the last bytes"));
        FileFeedPosition { segment: 0, file_id, offset: 100, anchor, sealed: false, began: began.map(str::to_owned) }
    }

    #[test]
    fn a_position_names_the_time_of_a_first_record_and_no_longer_text() {
        assert!(position(None).is_valid());
        assert!(position(Some("2026-11-28 02:00:00.500 UTC")).is_valid());
        assert!(position(Some(&"x".repeat(64))).is_valid());
        for wrong in ["", &"x".repeat(65)] {
            assert!(!position(Some(wrong)).is_valid(), "{wrong:?}");
        }
    }

    #[test]
    fn a_range_counts_as_read_although_the_folder_had_more() {
        let range = FileFeedRange { feed_id: digest(b"feed"), previous: None, end: position(None) };
        let whole = StateSourceCoverage::collected("log".into(), 3);
        let left_out = UnreadLog::Files(UnreadFiles { older_files: true, ..UnreadFiles::default() });
        let more = whole.clone().with_unread_log(Some(left_out));
        let part = StateSourceCoverage::observed("log".into(), 3, false);
        assert!(range.was_read(std::slice::from_ref(&whole), 100) && range.was_read(&[more], 3));
        assert!(!range.was_read(std::slice::from_ref(&part), 3) && !range.was_read(&[whole.clone(), part], 3));
        assert!(!range.was_read(&[whole], 101), "a record has at least one byte");
    }
}
