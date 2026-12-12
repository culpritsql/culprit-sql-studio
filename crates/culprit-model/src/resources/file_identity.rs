//! A file's counters are measurements, while its database, replica and reset
//! epoch are part of the population. Compare the latter in the same namespace
//! on an original observation and on its independently replayable shared copy.
use super::{FileIo, FileReference};
use crate::{REDACTED_PLACEHOLDER, RedactionStamps, SensitiveKind, StampLookup};

pub struct StorageIdentities<'a> {
    selected: &'a str,
    stamps: Option<StampLookup<'a>>,
}

impl<'a> StorageIdentities<'a> {
    pub fn new(selected: &'a str, stamps: Option<&'a RedactionStamps>) -> Self {
        Self { selected, stamps: stamps.map(RedactionStamps::lookup) }
    }

    pub fn key(&self, file: &FileReference) -> Option<String> {
        let Some(stamps) = &self.stamps else {
            // A native embedder may bind a file directly. External report ingress
            // removes supplied tokens before a detached scan can reach this point.
            return file.custody_key();
        };
        file.clone().projected(self.selected, stamps)?.custody_key()
    }
}

impl FileReference {
    fn projected(mut self, selected: &str, stamps: &StampLookup<'_>) -> Option<Self> {
        if stamps.mask(SensitiveKind::FilePath, &self.name) != self.name_token.as_ref()?.as_str() {
            return None;
        }
        let mut complete = true;
        self.redact_labels(Some(selected), |kind, raw| {
            let masked = stamps.mask(kind, raw);
            complete &= masked != REDACTED_PLACEHOLDER;
            masked
        });
        complete.then_some(self)
    }

    /// Share all private fields in the population together. A database's case
    /// variants refer to the selected source and must use its canonical token.
    pub fn redact_labels(&mut self, selected: Option<&str>, mut mask: impl FnMut(SensitiveKind, &str) -> String) {
        use SensitiveKind::{DatabaseName, Epoch, FilePath, Replica};
        self.name =
            self.name_token.as_ref().map_or_else(|| mask(FilePath, &self.name), |token| token.as_str().to_owned());
        if let Some(database) = &mut self.database {
            let source = selected.filter(|name| database.eq_ignore_ascii_case(name)).unwrap_or(database);
            *database = mask(DatabaseName, source);
        }
        let valid = self.context.is_valid();
        if let Some(id) = &mut self.context.replica_id {
            // Masking must never turn malformed input into valid latency accounting.
            *id = if valid { mask(Replica, id) } else { String::new() };
        }
        if let Some(at) = &mut self.stats_reset
            && !crate::redact::is_valid_timestamp(at)
        {
            *at = mask(Epoch, at);
        }
    }
}

impl FileIo {
    pub fn redact_labels(&mut self, selected: &str, mask: impl FnMut(SensitiveKind, &str) -> String) {
        let mut reference = self.reference();
        reference.redact_labels(Some(selected), mask);
        self.apply_labels(reference);
    }

    /// A finding can use only a complete projection bound to the original row.
    pub fn projected(&self, selected: &str, stamps: &StampLookup<'_>) -> Option<Self> {
        let reference = self.reference().projected(selected, stamps)?;
        let mut row = self.clone();
        row.apply_labels(reference);
        Some(row)
    }

    fn apply_labels(&mut self, reference: FileReference) {
        self.name = reference.name;
        self.database = reference.database;
        self.context = reference.context;
        self.stats_reset = reference.stats_reset;
    }
}
