//! Read a single append-only segment from the producer's atomically published rotation inventory.

use super::*;
use culprit_model::{
    error::Result,
    error_detail::CollectionStop,
    identity::SharedResourceIdentity,
    plan::{NativeLogLimits, digest},
};
use culprit_protocol::{FileFeedPosition, FileFeedRange};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path};

const MAX_INVENTORY_BYTES: usize = 128 * 1024;
const MAX_SEGMENTS: usize = 256;
const ANCHOR_BYTES: u64 = 512;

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
    fn open(feed: &FileFeedConfig, resource: &SharedResourceIdentity) -> Result<Self> {
        let file = regular_file(&feed.inventory, CollectionStop::SourceUnavailable)?;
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
                let mut components = Path::new(&s.file).components();
                !matches!(components.next(), Some(Component::Normal(name)) if name == s.file.as_str())
                    || components.next().is_some()
                    || s.file.contains(['/', '\\', ':'])
                    || s.file.len() > 255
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

pub(super) fn read(
    feed: &BoundFeed,
    previous: Option<FileFeedPosition>,
    limits: NativeLogLimits,
) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
    let started = chrono::Utc::now();
    let inventory = Inventory::open(&feed.config, &feed.resource)?;
    let segment = inventory.next(previous.as_ref())?;
    let directory = feed.config.inventory.parent().ok_or_else(invalid)?;
    let mut file = regular_file(&directory.join(&segment.file), CollectionStop::RetentionGap)?;
    let length = file.metadata().map_err(unavailable)?.len();
    if segment.sealed_bytes.is_some_and(|sealed| sealed != length) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let file_id = identity(&file, &segment.epoch)?;
    let resumed = previous.as_ref().filter(|p| p.segment == segment.sequence);
    let offset = resumed.map_or(0, |p| p.offset);
    if let Some(position) = resumed
        && (position.file_id != file_id || length < offset || position.anchor != anchor(&mut file, offset)?)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    file.seek(SeekFrom::Start(offset)).map_err(unavailable)?;
    let wanted = (length - offset).min(limits.input_bytes as u64) as usize;
    let mut bytes = vec![0; wanted];
    file.read_exact(&mut bytes).map_err(|_| CollectionStop::SourceChanged.error())?;
    let eof = segment.sealed_bytes == Some(offset + wanted as u64);
    let page = feed.config.decoder.decode(&bytes, eof, limits, &segment.epoch)?;
    if page.bytes == 0 && !bytes.is_empty() {
        let reason = if length - offset > wanted as u64 {
            CollectionStop::ByteLimit
        } else if eof {
            CollectionStop::InvalidPage
        } else {
            CollectionStop::SourceNotReady
        };
        return Err(reason.error());
    }
    let end_offset = offset + page.bytes as u64;
    let sealed = segment.sealed_bytes == Some(end_offset);
    let end_anchor = anchor(&mut file, end_offset)?;
    // Re-read the exact consumed prefix on the same handle. Copy-truncation or rewriting during decode cannot
    // pair an old observation with a checkpoint fingerprint calculated over replacement bytes.
    file.seek(SeekFrom::Start(offset)).map_err(unavailable)?;
    let mut verify = vec![0; page.bytes];
    file.read_exact(&mut verify).map_err(|_| CollectionStop::SourceChanged.error())?;
    if let Some(position) = resumed
        && anchor(&mut file, offset)? != position.anchor
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let final_length = file.metadata().map_err(unavailable)?.len();
    if verify != bytes[..page.bytes]
        || resumed.is_some_and(|p| p.sealed && !sealed)
        || final_length < length
        || segment.sealed_bytes.is_some_and(|sealed| sealed != final_length)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let end = FileFeedPosition { segment: segment.sequence, file_id, offset: end_offset, anchor: end_anchor, sealed };
    let range = FileFeedRange { feed_id: feed.id.clone(), previous, end };
    let source = feed.description(range, &segment.epoch, started, page.records.len())?;
    Ok((source, page.records))
}

fn anchor(file: &mut File, offset: u64) -> Result<String> {
    let count = offset.min(ANCHOR_BYTES);
    file.seek(SeekFrom::Start(offset - count)).map_err(unavailable)?;
    let mut bytes = vec![0; count as usize];
    file.read_exact(&mut bytes).map_err(|_| CollectionStop::SourceChanged.error())?;
    Ok(digest(&bytes))
}

fn regular_file(path: &Path, missing: CollectionStop) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound { missing.error() } else { unavailable(error) }
    })?;
    let metadata = file.metadata().map_err(unavailable)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid());
        }
    }
    if !metadata.is_file() {
        return Err(invalid());
    }
    Ok(file)
}

fn identity(file: &File, epoch: &str) -> Result<String> {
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

fn unavailable(_: std::io::Error) -> culprit_model::error::Error {
    CollectionStop::SourceUnavailable.error()
}
