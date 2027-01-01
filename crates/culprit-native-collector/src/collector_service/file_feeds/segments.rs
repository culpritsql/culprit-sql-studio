//! Reads one section of a log: of a file that a rotation inventory names, or of one that is in the server's folder.

use super::{
    folder::{LogFiles, Turn},
    *,
};
use culprit_model::{
    UtcInstant, coverage::UnreadFiles, error::Result, error_detail::CollectionStop, identity::SharedResourceIdentity,
    plan::digest,
};
use culprit_protocol::{CollectionBudget, FileFeedPosition, FileFeedRange, own_logs::LogPage};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_INVENTORY_BYTES: usize = 128 * 1024;
const MAX_SEGMENTS: usize = 256;
const ANCHOR_BYTES: u64 = 512;
const SEARCHED_AT_ONCE: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    stream: String,
    resource: SharedResourceIdentity,
    decoder: Decoder,
    segments: Vec<Segment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Segment {
    sequence: u64,
    file: String,
    /// Producer-attested native process generation for every record in this segment.
    epoch: String,
    sealed_bytes: Option<u64>,
}

impl Inventory {
    fn open(path: &Path, feed: &FileFeedConfig, resource: &SharedResourceIdentity) -> Result<Self> {
        let file = regular_file(path, CollectionStop::SourceUnavailable)?;
        let mut bytes = vec![];
        file.take(MAX_INVENTORY_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(unavailable)?;
        if bytes.len() > MAX_INVENTORY_BYTES {
            return Err(CollectionStop::ByteLimit.error());
        }
        let inventory: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if inventory.stream != feed.stream || inventory.resource != *resource || inventory.decoder != feed.decoder {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut names = BTreeSet::new();
        if inventory.segments.is_empty()
            || inventory.segments.len() > MAX_SEGMENTS
            || inventory.segments.iter().any(|s| {
                !super::folder::is_file_name(&s.file)
                    || !names.insert(&s.file)
                    || s.epoch.len() > 128
                    || s.epoch.is_empty()
                    || s.epoch.chars().any(char::is_control)
            })
        {
            return Err(invalid());
        }
        if inventory
            .segments
            .windows(2)
            .any(|s| s[0].sealed_bytes.is_none() || s[0].sequence.checked_add(1) != Some(s[1].sequence))
        {
            return Err(CollectionStop::RetentionGap.error());
        }
        Ok(inventory)
    }

    fn next(&self, previous: Option<&FileFeedPosition>) -> Result<&Segment> {
        let sequence = previous.map_or(0, |p| p.segment);
        let wanted = match previous {
            Some(p) if p.sealed && self.segments.last().is_some_and(|last| last.sequence > sequence) => {
                sequence.checked_add(1).ok_or_else(invalid)?
            }
            _ => sequence,
        };
        self.segments.iter().find(|s| s.sequence == wanted).ok_or_else(|| CollectionStop::RetentionGap.error())
    }
}

/// The file that a read goes on with, open.
struct Section {
    file: File,
    segment: u64,
    file_id: String,
    began: Option<String>,
    epoch: String,
    /// Nobody writes to this file any more.
    is_closed: bool,
    is_vouched_for: bool,
    left_out: UnreadFiles,
}

pub(super) fn read(
    feed: &BoundFeed,
    previous: Option<FileFeedPosition>,
    server_started_at: Option<UtcInstant>,
    budget: &CollectionBudget,
) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
    let started = culprit_collector::clock::now();
    let section = match &feed.config.files {
        LogFiles::Inventory(path) => listed(feed, path, previous.as_ref())?,
        LogFiles::Folder(folder) => {
            let epoch = server_started_at.ok_or_else(|| CollectionStop::SourceNotReady.error())?.into_string();
            match folder.turn(feed.config.decoder, previous.as_ref())? {
                Turn::Read { file, segment, is_closed, older_files } => {
                    let (now, handle) = folder
                        .open(file.name.clone(), feed.config.decoder)?
                        .filter(|(now, _)| *now == file)
                        .ok_or_else(|| CollectionStop::SourceChanged.error())?;
                    let left_out = UnreadFiles { older_files, ..UnreadFiles::default() };
                    let (file_id, began) = (now.file_id, Some(now.began));
                    Section { file: handle, segment, file_id, began, epoch, is_closed, is_vouched_for: false, left_out }
                }
                Turn::Lost => {
                    let end = previous.clone().ok_or_else(invalid)?;
                    return leave_rest(feed, previous, end, &epoch, started, UnreadFiles::default());
                }
            }
        }
    };
    section.read(feed, previous, budget, started)
}

/// The next file of the rotation inventory.
fn listed(feed: &BoundFeed, path: &Path, previous: Option<&FileFeedPosition>) -> Result<Section> {
    let inventory = Inventory::open(path, &feed.config, &feed.resource)?;
    let segment = inventory.next(previous)?;
    let directory = path.parent().ok_or_else(invalid)?;
    let file = regular_file(&directory.join(&segment.file), CollectionStop::RetentionGap)?;
    if segment.sealed_bytes.is_some_and(|sealed| file.metadata().ok().map(|file| file.len()) != Some(sealed)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(Section {
        file_id: identity(&file, &segment.epoch)?,
        file,
        segment: segment.sequence,
        began: None,
        epoch: segment.epoch.clone(),
        is_closed: segment.sealed_bytes.is_some(),
        is_vouched_for: true,
        left_out: UnreadFiles::default(),
    })
}

/// Go on behind a file whose rest can't be read, and say so.
fn leave_rest(
    feed: &BoundFeed,
    previous: Option<FileFeedPosition>,
    end: FileFeedPosition,
    epoch: &str,
    started: chrono::DateTime<chrono::Utc>,
    left_out: UnreadFiles,
) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
    let end = FileFeedPosition { sealed: true, ..end };
    let range = FileFeedRange { feed_id: feed.id.clone(), previous, from: None, end };
    let left_out = UnreadFiles { lost: true, ..left_out };
    Ok((feed.description(range, epoch, started, 0, left_out)?, Vec::new()))
}

impl Section {
    fn read(
        mut self,
        feed: &BoundFeed,
        previous: Option<FileFeedPosition>,
        budget: &CollectionBudget,
        started: chrono::DateTime<chrono::Utc>,
    ) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
        let limits = limits(budget, &feed.config.files);
        let file = &mut self.file;
        let length = file.metadata().map_err(unavailable)?.len();
        let resumed = previous.as_ref().filter(|p| p.segment == self.segment);
        let offset = resumed.map_or(0, |p| p.offset);
        if let Some(position) = resumed
            && (position.file_id != self.file_id || length < offset || position.anchor != anchor(file, offset)?)
        {
            if self.is_vouched_for {
                return Err(CollectionStop::SourceChanged.error());
            }
            let end = position.clone();
            return leave_rest(feed, previous, end, &self.epoch, started, self.left_out);
        }
        file.seek(SeekFrom::Start(offset)).map_err(unavailable)?;
        let wanted = (length - offset).min(limits.input_bytes as u64) as usize;
        let mut bytes = vec![0; wanted];
        file.read_exact(&mut bytes).map_err(|_| CollectionStop::SourceChanged.error())?;
        let has_more = length - offset > wanted as u64;
        let eof = self.is_closed && !has_more;
        let mut page = feed.config.decoder.read(&LogPage {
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
                end_of_record(file, feed.config.decoder, offset, budget.total_bytes)?
                    .or((is_in_reach && self.is_closed).then_some(length))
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
                let anchor = anchor(file, offset)?;
                let (segment, file_id, began) = (self.segment, self.file_id, self.began);
                let end = FileFeedPosition { segment, file_id, offset, anchor, sealed: true, began };
                return leave_rest(feed, previous, end, &self.epoch, started, self.left_out);
            }
        }
        let sealed = self.is_closed && end_offset == length;
        let end_anchor = anchor(file, end_offset)?;
        // Re-read the exact consumed prefix on the same handle. Copy-truncation or rewriting during decode cannot
        // pair an old observation with a checkpoint fingerprint calculated over replacement bytes.
        file.seek(SeekFrom::Start(offset)).map_err(unavailable)?;
        let mut verify = vec![0; wanted.min((end_offset - offset) as usize)];
        file.read_exact(&mut verify).map_err(|_| CollectionStop::SourceChanged.error())?;
        if let Some(position) = resumed
            && anchor(file, offset)? != position.anchor
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let final_length = file.metadata().map_err(unavailable)?.len();
        if verify != bytes[..verify.len()]
            || resumed.is_some_and(|p| p.sealed && !sealed)
            || final_length < length
            || self.is_closed && final_length != length
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let end = FileFeedPosition {
            segment: self.segment,
            file_id: self.file_id,
            offset: end_offset,
            anchor: end_anchor,
            sealed,
            began: self.began,
        };
        let left_out = UnreadFiles { older_files: self.left_out.older_files, ..page.left_out };
        let range = FileFeedRange { feed_id: feed.id.clone(), previous, from: None, end };
        let source = feed.description(range, &self.epoch, started, page.records.len(), left_out)?;
        Ok((source, page.records))
    }
}

/// Where the entry ends that begins at `offset`, or `None` if its end isn't `within` so many bytes.
fn end_of_record(file: &mut File, decoder: Decoder, offset: u64, within: u32) -> Result<Option<u64>> {
    file.seek(SeekFrom::Start(offset)).map_err(unavailable)?;
    let mut rest = file.take(within.into());
    let (mut part, mut before, mut is_quoted) = (vec![0; SEARCHED_AT_ONCE], offset, false);
    loop {
        let read = rest.read(&mut part).map_err(unavailable)?;
        if read == 0 {
            return Ok(None);
        }
        if let Some(end) = decoder.end_of_record()(&part[..read], &mut is_quoted) {
            return Ok(Some(before + end as u64));
        }
        before += read as u64;
    }
}

fn anchor(file: &mut File, offset: u64) -> Result<String> {
    let count = offset.min(ANCHOR_BYTES);
    file.seek(SeekFrom::Start(offset - count)).map_err(unavailable)?;
    let mut bytes = vec![0; count as usize];
    file.read_exact(&mut bytes).map_err(|_| CollectionStop::SourceChanged.error())?;
    Ok(digest(&bytes))
}

fn regular_file(path: &Path, missing: CollectionStop) -> Result<File> {
    culprit_admission::durable_fs::open_regular(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => missing.error(),
        std::io::ErrorKind::InvalidData => invalid(),
        _ => unavailable(error),
    })
}

pub(super) fn identity(file: &File, epoch: &str) -> Result<String> {
    #[cfg(unix)]
    let native = {
        use std::os::unix::fs::MetadataExt;
        let info = file.metadata().map_err(unavailable)?;
        (info.dev(), info.ino())
    };
    #[cfg(windows)]
    let native = {
        let info = winapi_util::file::information(file).map_err(unavailable)?;
        (info.volume_serial_number(), info.file_index())
    };
    let created = file.metadata().map_err(unavailable)?.created().ok();
    Ok(digest(&serde_json::to_vec(&(native, created, epoch)).map_err(|_| invalid())?))
}

pub(super) fn unavailable(_: std::io::Error) -> culprit_model::error::Error {
    CollectionStop::SourceUnavailable.error()
}
