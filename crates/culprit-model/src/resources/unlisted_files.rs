//! A scan lists the files that took longest and adds the others up, so that an average still covers every file.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{FileIo, Pressure};
use crate::Counter;

/// Files that a scan lists one by one.
const LISTED_FILES: usize = 24;

/// The files of one population that a scan doesn't list.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct UnlistedFiles {
    pub files: u32,
    /// Their counters together. It has no name, because it isn't one file.
    pub total: FileIo,
}

impl UnlistedFiles {
    fn of(file: FileIo) -> Self {
        let total = FileIo { name: String::new(), logical_size: None, maximum_size: None, ..file };
        Self { files: 1, total }
    }

    /// A file without a time stays apart from those with one. Together they would have no time at all.
    fn accepts(&self, file: &FileIo) -> bool {
        self.total.same_population(file)
            && self.total.read_ms.is_some() == file.read_ms.is_some()
            && self.total.write_ms.is_some() == file.write_ms.is_some()
    }

    fn add(&mut self, file: &FileIo) {
        let sum = |a: Option<f64>, b: Option<f64>| a.zip(b).map(|(a, b)| a + b);
        let count = |a: Option<Counter>, b: Option<Counter>| {
            a.zip(b).and_then(|(a, b)| a.get().checked_add(b.get())).map(Counter::new)
        };
        let total = &mut self.total;
        self.files = self.files.saturating_add(1);
        total.reads += file.reads;
        total.read_ms = sum(total.read_ms, file.read_ms);
        total.queued_read_ms = count(total.queued_read_ms, file.queued_read_ms);
        total.read_bytes = sum(total.read_bytes, file.read_bytes);
        total.writes += file.writes;
        total.write_ms = sum(total.write_ms, file.write_ms);
        total.queued_write_ms = count(total.queued_write_ms, file.queued_write_ms);
        total.write_bytes = sum(total.write_bytes, file.write_bytes);
    }
}

impl FileIo {
    /// Whether the counters of both files can be added up: they count the same operations, for the same reader, since
    /// the same moment.
    pub fn same_population(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.context == other.context
            && self.database == other.database
            && self.scope == other.scope
            && self.stats_reset == other.stats_reset
            && self.write_operation == other.write_operation
    }
}

impl Pressure {
    /// Keep every file that was read: the ones that took longest in a list, the others added up.
    pub fn keep_files(&mut self, mut files: Vec<FileIo>) {
        let took = |file: &FileIo| file.read_ms.unwrap_or_default() + file.write_ms.unwrap_or_default();
        files.sort_by(|a, b| {
            took(b).total_cmp(&took(a)).then_with(|| a.database.cmp(&b.database)).then_with(|| a.name.cmp(&b.name))
        });
        let others = files.split_off(files.len().min(LISTED_FILES));
        self.files = files;
        self.unlisted_files.clear();
        for file in others {
            match self.unlisted_files.iter_mut().find(|unlisted| unlisted.accepts(&file)) {
                Some(unlisted) => unlisted.add(&file),
                None => self.unlisted_files.push(UnlistedFiles::of(file)),
            }
        }
    }

    /// How many files were read, listed or not.
    pub fn file_count(&self) -> usize {
        self.unlisted_files
            .iter()
            .fold(self.files.len(), |count, unlisted| count.saturating_add(unlisted.files as usize))
    }

    /// The counters of every file that was read: one row for each listed file, and one for each group of the others.
    pub fn measured_files(&self) -> impl Iterator<Item = &FileIo> + Clone {
        self.files.iter().chain(self.unlisted_files.iter().map(|unlisted| &unlisted.total))
    }
}

#[cfg(test)]
mod tests;
