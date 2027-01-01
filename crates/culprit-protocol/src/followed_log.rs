//! Goes on in a server's log where the last read ended. The bytes come from the folder of the log or through the
//! connection, and the rules are the same: only whole records, no record twice, and a word about all that is missing.
use crate::{
    CollectionBudget, FileFeedPosition,
    own_logs::{EndOfRecord, LogPage},
};
use async_trait::async_trait;
use culprit_model::{Result, coverage::UnreadFiles, error_detail::CollectionStop, plan::NativeLogLimits, plan::digest};

/// So many bytes before a position show that it is still the same file.
const ANCHOR_BYTES: u64 = 512;
const SEARCHED_AT_ONCE: u64 = 256 * 1024;

/// One file of a log, open.
#[async_trait]
pub trait LogBytes: Send {
    async fn length(&mut self) -> Result<u64>;
    /// Exactly so many bytes, or `SourceChanged` if the file doesn't have them any more.
    async fn bytes(&mut self, from: u64, count: usize) -> Result<Vec<u8>>;
    /// Whether the file still has what was read from here. Somebody can write it anew during the read.
    async fn still_has(&mut self, from: u64, read: &[u8]) -> Result<bool>;
}

/// Where a source that comes through a connection learns how far its log was read.
#[async_trait]
pub trait LogPositions: Send + Sync {
    /// The end of the last read, which this one follows. The log belongs to this read from now on, so that no other one can
    /// bring the same entries. Ask only for a log that answers.
    async fn go_on(&self, feed_id: &str) -> Result<Option<FileFeedPosition>>;
}

/// A file with at least the beginning of a record. The files of a server sort by the time of that record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogFile {
    pub began: String,
    pub name: String,
    pub file_id: String,
}

/// What a read does next.
#[derive(Debug, PartialEq, Eq)]
pub enum Turn {
    Read {
        file: LogFile,
        segment: u64,
        /// The server writes to a later file by now.
        is_closed: bool,
        older_files: bool,
    },
    /// The file isn't there any more, or it's another one under the same name.
    Lost,
}

impl Turn {
    /// `files` are the newest ones, in the order in which the server began them. `has_more` if there are older ones.
    pub fn after(previous: Option<&FileFeedPosition>, files: &[LogFile], has_more: bool) -> Result<Self> {
        let Some(previous) = previous else {
            // Without a file, the log is switched off, or somebody named the wrong files.
            let file = files.last().cloned().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
            let older_files = has_more || files.len() > 1;
            return Ok(Self::Read { file, segment: 0, is_closed: false, older_files });
        };
        let current = files.iter().position(|file| file.file_id == previous.file_id);
        let next = match (current, &previous.began) {
            (Some(current), _) => Some(current + 1),
            (None, Some(began)) => files.iter().position(|file| file.began > *began),
            (None, None) => files.len().checked_sub(1),
        };
        let (index, segment) = match (previous.sealed, current) {
            (false, Some(current)) => (current, previous.segment),
            (false, None) => return Ok(Self::Lost),
            (true, _) => {
                let segment = previous.segment.checked_add(1).ok_or_else(|| CollectionStop::InvalidPage.error())?;
                (next.unwrap_or(files.len()), segment)
            }
        };
        let file = files.get(index).cloned().ok_or_else(|| CollectionStop::SourceNotReady.error())?;
        let older_files = has_more && current.is_none();
        Ok(Self::Read { file, segment, is_closed: index + 1 < files.len(), older_files })
    }
}

/// What the decoder of a log's format found in a page.
pub struct DecodedPage<Rows> {
    pub rows: Rows,
    /// The bytes of the page that these rows take.
    pub bytes: usize,
    pub left_out: UnreadFiles,
}

/// How far a read came, and what it has.
pub struct LogRead<Rows> {
    /// See [`crate::FileFeedRange::from`].
    pub from: Option<u64>,
    pub end: FileFeedPosition,
    pub rows: Rows,
    pub left_out: UnreadFiles,
}

impl<Rows: Default> LogRead<Rows> {
    /// Go on behind a file whose rest can't be read, and say so.
    pub fn without_the_rest(of: FileFeedPosition, left_out: UnreadFiles) -> Self {
        let end = FileFeedPosition { sealed: true, ..of };
        Self { from: None, end, rows: Rows::default(), left_out: UnreadFiles { lost: true, ..left_out } }
    }
}

/// The file that a read goes on with.
pub struct LogSection<Bytes> {
    pub file: Bytes,
    pub segment: u64,
    /// Where the read goes on, if not behind the last one. What lies between is in `left_out`.
    pub from: Option<u64>,
    pub file_id: String,
    pub began: Option<String>,
    /// When the server started that writes the log.
    pub epoch: String,
    /// Nobody writes to this file any more.
    pub is_closed: bool,
    /// Somebody answers for it that this is the right file, and the whole one.
    pub is_vouched_for: bool,
    pub left_out: UnreadFiles,
}

impl<Bytes: LogBytes> LogSection<Bytes> {
    pub async fn read<Rows: Default>(
        mut self,
        previous: Option<&FileFeedPosition>,
        budget: &CollectionBudget,
        limits: NativeLogLimits,
        decode: impl FnOnce(&LogPage<'_>) -> Result<DecodedPage<Rows>>,
        end_of_record: EndOfRecord,
    ) -> Result<LogRead<Rows>> {
        let length = self.file.length().await?;
        let resumed = previous.filter(|position| position.segment == self.segment);
        let last = resumed.map_or(0, |position| position.offset);
        if let Some(position) = resumed
            && (position.file_id != self.file_id || length < last || position.anchor != self.anchor(last).await?)
        {
            if self.is_vouched_for {
                return Err(CollectionStop::SourceChanged.error());
            }
            return Ok(LogRead::without_the_rest(position.clone(), self.left_out));
        }
        let offset = self.from.unwrap_or(last);
        if length < offset {
            return Err(CollectionStop::SourceChanged.error());
        }
        let wanted = (length - offset).min(limits.input_bytes as u64) as usize;
        let bytes = self.file.bytes(offset, wanted).await?;
        let has_more = length - offset > wanted as u64;
        let eof = self.is_closed && !has_more;
        let mut page = decode(&LogPage {
            bytes: &bytes,
            limits,
            last: eof,
            epoch: &self.epoch,
            is_vouched_for: self.is_vouched_for,
        })?;
        let mut end_offset = offset + page.bytes as u64;
        if page.bytes == 0 && !bytes.is_empty() {
            let is_in_reach = length - offset <= u64::from(budget.total_bytes);
            // The entry is longer than a read. It may not hide what the server writes after it.
            let end = if has_more {
                let end = self.end_of_record(end_of_record, offset..length, budget.total_bytes).await?;
                end.or((is_in_reach && self.is_closed).then_some(length))
            } else {
                None
            };
            if let Some(end) = end {
                end_offset = end;
                page.left_out.unreadable += 1;
            } else if is_in_reach {
                let reason = if eof { CollectionStop::InvalidPage } else { CollectionStop::SourceNotReady };
                return Err(reason.error());
            } else if self.is_vouched_for {
                return Err(CollectionStop::ByteLimit.error());
            } else {
                let anchor = self.anchor(offset).await?;
                let Self { segment, file_id, began, left_out, .. } = self;
                let end = FileFeedPosition { segment, file_id, offset, anchor, sealed: true, began };
                return Ok(LogRead::without_the_rest(end, left_out));
            }
        }
        let sealed = self.is_closed && end_offset == length;
        let anchor = self.anchor(end_offset).await?;
        // Copy-truncation or rewriting during decode cannot pair an old observation with a checkpoint fingerprint
        // calculated over replacement bytes.
        let consumed = wanted.min((end_offset - offset) as usize);
        let is_same = self.file.still_has(offset, &bytes[..consumed]).await?;
        if let Some(position) = resumed
            && self.anchor(last).await? != position.anchor
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let final_length = self.file.length().await?;
        if !is_same
            || resumed.is_some_and(|position| position.sealed && !sealed)
            || final_length < length
            || self.is_closed && final_length != length
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let end = FileFeedPosition {
            segment: self.segment,
            file_id: self.file_id,
            offset: end_offset,
            anchor,
            sealed,
            began: self.began,
        };
        Ok(LogRead { from: self.from, end, rows: page.rows, left_out: self.left_out.and(page.left_out) })
    }

    /// Where the entry ends that begins there, or `None` if its end isn't `within` so many bytes.
    async fn end_of_record(
        &mut self,
        end_of_record: EndOfRecord,
        rest: std::ops::Range<u64>,
        within: u32,
    ) -> Result<Option<u64>> {
        let (mut at, mut is_quoted) = (rest.start, false);
        let end = rest.end.min(rest.start + u64::from(within));
        while at < end {
            let part = self.file.bytes(at, (end - at).min(SEARCHED_AT_ONCE) as usize).await?;
            if let Some(found) = end_of_record(&part, &mut is_quoted) {
                return Ok(Some(at + found as u64));
            }
            at += part.len() as u64;
        }
        Ok(None)
    }

    async fn anchor(&mut self, offset: u64) -> Result<String> {
        let count = offset.min(ANCHOR_BYTES);
        Ok(digest(&self.file.bytes(offset - count, count as usize).await?))
    }
}

#[cfg(test)]
mod tests;
