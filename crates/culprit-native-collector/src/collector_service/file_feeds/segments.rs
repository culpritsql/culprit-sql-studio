//! Reads one section of a log: of a file that a rotation inventory names, or of one that is in the server's folder.

use super::{folder::LogFiles, *};
use culprit_core::supplied_logs::PageRecords;
use culprit_model::{
    UtcInstant, coverage::UnreadFiles, error::Result, error_detail::CollectionStop, identity::SharedResourceIdentity,
    plan::digest,
};
use culprit_protocol::{
    CollectionBudget, FileFeedPosition, FileFeedRange,
    followed_log::{DecodedPage, LogBytes, LogRead, LogSection, Turn},
    own_logs::LogPage,
};
use futures_util::FutureExt;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_INVENTORY_BYTES: usize = 128 * 1024;
const MAX_SEGMENTS: usize = 256;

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

/// A file of the log. Its bytes are there at once, so nothing here ever waits.
struct OpenFile(File);

#[async_trait::async_trait]
impl LogBytes for OpenFile {
    async fn length(&mut self) -> Result<u64> {
        Ok(self.0.metadata().map_err(unavailable)?.len())
    }

    async fn bytes(&mut self, from: u64, count: usize) -> Result<Vec<u8>> {
        self.0.seek(SeekFrom::Start(from)).map_err(unavailable)?;
        let mut bytes = vec![0; count];
        self.0.read_exact(&mut bytes).map_err(|_| CollectionStop::SourceChanged.error())?;
        Ok(bytes)
    }

    /// Re-reads the exact consumed prefix on the same handle.
    async fn still_has(&mut self, from: u64, read: &[u8]) -> Result<bool> {
        Ok(self.bytes(from, read.len()).await? == read)
    }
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
                    let (file, file_id, began) = (OpenFile(handle), now.file_id, Some(now.began));
                    LogSection {
                        file,
                        segment,
                        from: None,
                        file_id,
                        began,
                        epoch,
                        is_closed,
                        is_vouched_for: false,
                        left_out,
                    }
                }
                Turn::Lost => {
                    let end = previous.clone().ok_or_else(invalid)?;
                    return described(
                        LogRead::without_the_rest(end, UnreadFiles::default()),
                        feed,
                        previous,
                        &epoch,
                        started,
                    );
                }
            }
        }
    };
    let (decoder, epoch) = (feed.config.decoder, section.epoch.clone());
    let decode = |page: &LogPage<'_>| {
        let PageRecords { records, bytes, left_out } = decoder.read(page)?;
        Ok(DecodedPage { rows: records, bytes, left_out })
    };
    let limits = limits(budget, &feed.config.files);
    let read = section.read(previous.as_ref(), budget, limits, decode, decoder.end_of_record());
    let read = read.now_or_never().ok_or_else(|| CollectionStop::SourceUnavailable.error())??;
    described(read, feed, previous, &epoch, started)
}

fn described(
    read: LogRead<Vec<TelemetryRecord>>,
    feed: &BoundFeed,
    previous: Option<FileFeedPosition>,
    epoch: &str,
    started: chrono::DateTime<chrono::Utc>,
) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
    let range = FileFeedRange { feed_id: feed.id.clone(), previous, from: read.from, end: read.end };
    Ok((feed.description(range, epoch, started, read.rows.len(), read.left_out)?, read.rows))
}

/// The next file of the rotation inventory.
fn listed(feed: &BoundFeed, path: &Path, previous: Option<&FileFeedPosition>) -> Result<LogSection<OpenFile>> {
    let inventory = Inventory::open(path, &feed.config, &feed.resource)?;
    let segment = inventory.next(previous)?;
    let directory = path.parent().ok_or_else(invalid)?;
    let file = regular_file(&directory.join(&segment.file), CollectionStop::RetentionGap)?;
    if segment.sealed_bytes.is_some_and(|sealed| file.metadata().ok().map(|file| file.len()) != Some(sealed)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(LogSection {
        file_id: identity(&file, &segment.epoch)?,
        file: OpenFile(file),
        segment: segment.sequence,
        from: None,
        began: None,
        epoch: segment.epoch.clone(),
        is_closed: segment.sealed_bytes.is_some(),
        is_vouched_for: true,
        left_out: UnreadFiles::default(),
    })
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
