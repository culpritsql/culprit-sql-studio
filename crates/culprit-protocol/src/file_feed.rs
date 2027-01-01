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
    /// The read went on here instead of where the last one ended, because the server wrote more than one read takes. What
    /// lies between was left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub from: Option<u64>,
    pub end: FileFeedPosition,
}

impl FileFeedRange {
    pub fn source_id(&self) -> String {
        format!("file-feed-{}", self.feed_id)
    }

    /// Whether a read of all of this range can have so many records, also if the server's folder had more than the range. A
    /// read that went on further down has to say that it left something out.
    pub fn was_read(&self, sources: &[StateSourceCoverage], records: u32) -> bool {
        sources.iter().all(|log| log.complete_scope && self.from.is_none() || log.unread_log.is_some())
            && self.bytes_read().is_some_and(|bytes| u64::from(records) <= bytes)
    }

    pub fn bytes_read(&self) -> Option<u64> {
        if !valid_digest(&self.feed_id) || !self.end.is_valid() {
            return None;
        }
        self.end.offset.checked_sub(self.start()?)
    }

    /// Where in its file the read began. `None` if it can't follow the last one.
    fn start(&self) -> Option<u64> {
        let Self { previous, from, end, .. } = self;
        let Some(previous) = previous else {
            return (end.segment == 0).then_some(from.unwrap_or(0));
        };
        if !previous.is_valid() {
            return None;
        }
        if previous.segment == end.segment {
            let is_same = previous.file_id == end.file_id
                && (!previous.sealed || previous == end)
                && (previous.offset != end.offset || previous.anchor == end.anchor)
                && from.is_none_or(|from| from > previous.offset);
            return is_same.then_some(from.unwrap_or(previous.offset));
        }
        let is_later = if previous.file_id == end.file_id {
            from.is_some_and(|from| from > previous.offset)
        } else {
            previous.sealed || from.is_some()
        };
        (is_later && previous.segment.checked_add(1) == Some(end.segment)).then_some(from.unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StreamAdvance;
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
        let range = FileFeedRange { feed_id: digest(b"feed"), previous: None, from: None, end: position(None) };
        let whole = StateSourceCoverage::collected("log".into(), 3);
        let left_out = UnreadLog::Files(UnreadFiles { older_files: true, ..UnreadFiles::default() });
        let more = whole.clone().with_unread_log(Some(left_out));
        let part = StateSourceCoverage::observed("log".into(), 3, false);
        assert!(range.was_read(std::slice::from_ref(&whole), 100) && range.was_read(&[more], 3));
        assert!(!range.was_read(std::slice::from_ref(&part), 3) && !range.was_read(&[whole.clone(), part], 3));
        assert!(!range.was_read(&[whole], 101), "a record has at least one byte");
    }

    fn range(previous: Option<FileFeedPosition>, from: Option<u64>, end: FileFeedPosition) -> FileFeedRange {
        FileFeedRange { feed_id: digest(b"feed"), previous, from, end }
    }

    #[test]
    fn only_the_advance_of_a_followed_log_counts_as_one() {
        let of_a_log = StreamAdvance::from_file_range(&range(None, None, position(None))).unwrap();
        assert!(of_a_log.is_file_feed());
        assert_eq!(StreamAdvance::feed_of_key(&of_a_log.stream_key), Some(digest(b"feed").as_str()));
        for key in ["change-feed/1".to_owned(), "file-feed/".into(), "file-feed/a name".into(), digest(b"feed")] {
            let other = StreamAdvance { stream_key: key, ..of_a_log.clone() };
            assert!(!other.is_file_feed(), "{}", other.stream_key);
        }
    }

    /// The position further down in the same file.
    fn later(offset: u64) -> FileFeedPosition {
        FileFeedPosition { offset, anchor: digest(&offset.to_be_bytes()), ..position(None) }
    }

    #[test]
    fn a_read_that_went_on_further_down_counts_only_its_own_bytes() {
        let other = |offset| FileFeedPosition { segment: 1, file_id: digest(b"next file"), ..later(offset) };
        let sealed = FileFeedPosition { sealed: true, ..position(None) };
        let taken = [
            // The first read of a log.
            (None, None, position(None), Some(100)),
            (None, Some(60), position(None), Some(40)),
            (None, Some(101), position(None), None),
            // In the same file, behind what was left out.
            (Some(position(None)), None, later(150), Some(50)),
            (Some(position(None)), Some(130), later(150), Some(20)),
            (Some(position(None)), Some(100), later(150), None),
            (Some(sealed.clone()), Some(130), later(150), None),
            (Some(position(None)), Some(100), position(None), None),
            // Nothing new, or other bytes where the last read ended.
            (Some(position(None)), None, position(None), Some(0)),
            (Some(position(None)), None, FileFeedPosition { anchor: digest(b"other bytes"), ..position(None) }, None),
            // In the next one.
            (Some(sealed.clone()), None, other(30), Some(30)),
            (Some(sealed.clone()), Some(10), other(30), Some(20)),
            (Some(position(None)), None, other(30), None),
            (Some(position(None)), Some(0), other(30), Some(30)),
            (Some(position(None)), Some(0), FileFeedPosition { segment: 2, ..other(30) }, None),
            // The rest of the file couldn't be read, and the server still writes to it.
            (Some(sealed.clone()), None, FileFeedPosition { segment: 1, ..later(150) }, None),
            (Some(sealed.clone()), Some(100), FileFeedPosition { segment: 1, ..later(150) }, None),
            (Some(sealed), Some(140), FileFeedPosition { segment: 1, ..later(150) }, Some(10)),
        ];
        for (previous, from, end, bytes) in taken {
            let range = range(previous, from, end);
            assert_eq!(range.bytes_read(), bytes, "{range:?}");
        }
    }

    #[test]
    fn a_read_that_went_on_further_down_has_to_say_so() {
        let skipping = range(Some(position(None)), Some(130), later(150));
        let whole = StateSourceCoverage::collected("log".into(), 3);
        let left_out = UnreadLog::Files(UnreadFiles { lost: true, ..UnreadFiles::default() });
        assert!(!skipping.was_read(std::slice::from_ref(&whole), 3));
        assert!(skipping.was_read(&[whole.with_unread_log(Some(left_out))], 3));
    }
}
