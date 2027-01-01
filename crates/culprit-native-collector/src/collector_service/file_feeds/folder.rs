//! Finds the files of a log in the folder where the server writes them.
//!
//! The folder and the names come from the collector's own configuration, and never from the server. Whoever can write to
//! the folder can't lead the collector out of it: it opens regular files that are directly in there, and follows a link
//! only to such a file.

use super::{Decoder, invalid, segments};
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_protocol::FileFeedPosition;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    io::Read,
    path::{Component, Path, PathBuf},
};

/// The newest ones. A server that starts a file every hour gets to this number in ten days.
const MAX_FILES: usize = 256;
/// The first record begins with its time.
const BEGINNING: u64 = 128;

/// Where the files of a log are.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogFiles {
    /// A list of the files, which whoever rotates them keeps up to date.
    Inventory(PathBuf),
    /// The folder where the server writes them.
    Folder(LogFolder),
}

impl LogFiles {
    pub(super) fn is_valid(&self) -> bool {
        let (path, names) = match self {
            Self::Inventory(path) => (path, None),
            Self::Folder(LogFolder { path, names }) => (path, Some(names)),
        };
        path.is_absolute()
            && path.file_name().is_some()
            && !path.components().any(|part| matches!(part, Component::ParentDir))
            && names.is_none_or(|names| is_file_name(names))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogFolder {
    pub path: PathBuf,
    /// The names of the files. `*` stands for any characters.
    pub names: String,
}

/// A file with at least the beginning of a record. The files of a server sort by the time of that record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct LogFile {
    pub began: String,
    pub name: String,
    pub file_id: String,
}

/// What a read does next.
pub(super) enum Turn {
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

impl LogFolder {
    pub(super) fn turn(&self, decoder: Decoder, previous: Option<&FileFeedPosition>) -> Result<Turn> {
        let (files, has_more) = self.files(decoder)?;
        let Some(previous) = previous else {
            // Without a file, the log is switched off, or the names in the configuration are wrong.
            let file = files.last().cloned().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
            let older_files = has_more || files.len() > 1;
            return Ok(Turn::Read { file, segment: 0, is_closed: false, older_files });
        };
        let current = files.iter().position(|file| file.file_id == previous.file_id);
        let next = match (current, &previous.began) {
            (Some(current), _) => Some(current + 1),
            (None, Some(began)) => files.iter().position(|file| file.began > *began),
            (None, None) => files.len().checked_sub(1),
        };
        let (index, segment) = match (previous.sealed, current) {
            (false, Some(current)) => (current, previous.segment),
            (false, None) => return Ok(Turn::Lost),
            (true, _) => (next.unwrap_or(files.len()), previous.segment.checked_add(1).ok_or_else(invalid)?),
        };
        let file = files.get(index).cloned().ok_or_else(|| CollectionStop::SourceNotReady.error())?;
        let older_files = has_more && current.is_none();
        Ok(Turn::Read { file, segment, is_closed: index + 1 < files.len(), older_files })
    }

    /// The files with a record, in the order in which the server began them, and whether there are more than these.
    fn files(&self, decoder: Decoder) -> Result<(Vec<LogFile>, bool)> {
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.path).map_err(segments::unavailable)? {
            let entry = entry.map_err(segments::unavailable)?;
            let Some(name) = entry.file_name().to_str().filter(|name| matches(&self.names, name)).map(str::to_owned)
            else {
                continue;
            };
            let Some(name) = self.regular(name) else { continue };
            // A file can go while the folder is read.
            let Ok(changed) = fs::symlink_metadata(self.path.join(&name)).and_then(|file| file.modified()) else {
                continue;
            };
            found.push((changed, name));
        }
        found.sort_unstable();
        found.dedup_by(|a, b| a.1 == b.1);
        let has_more = found.len() > MAX_FILES;
        let newest = found.split_off(found.len().saturating_sub(MAX_FILES));
        let mut files = Vec::with_capacity(newest.len());
        for (_, name) in newest {
            if let Some((file, _)) = self.open(name, decoder)? {
                files.push(file);
            }
        }
        files.sort_unstable();
        Ok((files, has_more))
    }

    /// The name of the regular file that this name in the folder stands for.
    fn regular(&self, name: String) -> Option<String> {
        let path = self.path.join(&name);
        let name = if fs::symlink_metadata(&path).ok()?.is_symlink() {
            let target = fs::read_link(&path).ok()?;
            let inside = target.strip_prefix(&self.path).unwrap_or(&target);
            inside.to_str().filter(|name| is_file_name(name))?.to_owned()
        } else {
            name
        };
        fs::symlink_metadata(self.path.join(&name)).ok()?.is_file().then_some(name)
    }

    /// `None` if the file is gone, or has no record yet that begins like one of this log.
    pub(super) fn open(&self, name: String, decoder: Decoder) -> Result<Option<(LogFile, fs::File)>> {
        let file = match culprit_admission::durable_fs::open_regular(&self.path.join(&name)) {
            Ok(file) => file,
            Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData) => {
                return Ok(None);
            }
            Err(error) => return Err(segments::unavailable(error)),
        };
        let mut beginning = Vec::new();
        (&file).take(BEGINNING).read_to_end(&mut beginning).map_err(segments::unavailable)?;
        let Some(began) = decoder.began(&beginning).map(str::to_owned) else { return Ok(None) };
        let file_id = segments::identity(&file, &began)?;
        Ok(Some((LogFile { began, name, file_id }, file)))
    }
}

/// Directly in a folder, on every system.
pub(super) fn is_file_name(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!((parts.next(), parts.next()), (Some(Component::Normal(only)), None) if only == name)
        && name.len() <= 255
        && !name.chars().any(|character| matches!(character, '/' | '\\' | ':') || character.is_control())
}

fn matches(pattern: &str, name: &str) -> bool {
    let Some((first, rest)) = pattern.split_once('*') else { return pattern == name };
    let (middle, last) = rest.rsplit_once('*').unwrap_or(("", rest));
    let Some(mut name) = name.strip_prefix(first).and_then(|name| name.strip_suffix(last)) else { return false };
    middle.split('*').all(|part| {
        let found = name.split_once(part).map(|(_, after)| after);
        name = found.unwrap_or(name);
        found.is_some()
    })
}

#[cfg(test)]
mod tests;
