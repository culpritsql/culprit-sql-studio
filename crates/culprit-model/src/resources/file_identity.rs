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
    /// Bind a checked-in file population without access to a workspace key.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fixture_stamps(selected: &str, files: &[FileIo]) -> RedactionStamps {
        use crate::RedactionToken;
        use std::collections::BTreeMap;

        // Preserve the typed file tokens and intentionally unbound rows in these fixtures.
        let mut entries = BTreeMap::new();
        for file in files {
            if let Some(token) = &file.name_token {
                entries.insert((SensitiveKind::FilePath, file.name.clone()), token.clone());
            }
        }
        let mut next = 0u64;
        let mut issue = |kind: SensitiveKind, raw: &str| {
            entries.entry((kind, raw.to_owned())).or_insert_with(|| {
                next += 1;
                RedactionToken::parse(&format!("redacted-{next:064x}")).unwrap()
            });
        };
        issue(SensitiveKind::DatabaseName, selected);
        for file in files {
            file.visit_sensitive(&mut issue);
        }
        RedactionStamps::from_entries(entries)
    }

    pub fn new(selected: &'a str, stamps: Option<&'a RedactionStamps>) -> Self {
        Self { selected, stamps: stamps.map(RedactionStamps::lookup) }
    }

    pub fn key(&self, file: &FileReference) -> Option<String> {
        let Some(stamps) = &self.stamps else {
            // Embedders may supply an already projected reference. A name token
            // alone cannot establish identity for a file with private context.
            return file.custody_key();
        };
        file.clone().projected(Some(self.selected), stamps)?.key()
    }
}

/// Only a complete projection may participate in a portable evidence key.
#[derive(serde::Serialize)]
#[serde(transparent)]
pub(super) struct ProjectedFile(FileReference);

impl FileReference {
    /// A shared reference is self-contained only when all its labels are already projected.
    /// For an original file, use the admitted snapshot's stamps through [StorageIdentities].
    pub fn custody_key(&self) -> Option<String> {
        self.clone().projected(None, &StampLookup::shared())?.key()
    }

    fn projected(mut self, selected: Option<&str>, stamps: &StampLookup<'_>) -> Option<ProjectedFile> {
        let mut complete = self.context.is_valid();
        self.redact_labels(selected, |kind, raw| {
            let masked = stamps.mask(kind, raw);
            complete &= masked != REDACTED_PLACEHOLDER;
            masked
        });
        (complete && self.name_token.is_some()).then_some(ProjectedFile(self))
    }

    /// Share all private fields in the population together. A database's case
    /// variants refer to the selected source and must use its canonical token.
    pub fn redact_labels(&mut self, selected: Option<&str>, mut mask: impl FnMut(SensitiveKind, &str) -> String) {
        use SensitiveKind::{DatabaseName, Epoch, FilePath, Replica};
        let Self { name, name_token, kind: _, context, database, scope: _, stats_reset, write_operation: _ } = self;
        // A claimed token is never proof by itself. Retain the receipt only if
        // this source independently resolves the original label to that token.
        *name = mask(FilePath, name);
        if name_token.as_ref().is_some_and(|token| token.as_str() != name.as_str()) {
            *name_token = None;
        }
        if let Some(database) = database {
            let source = selected.filter(|name| database.eq_ignore_ascii_case(name)).unwrap_or(database);
            *database = mask(DatabaseName, source);
        }
        let valid = context.is_valid();
        let super::FileIoContext { read: _, write: _, replica_id } = context;
        if let Some(id) = replica_id {
            // Masking must never turn malformed input into valid latency accounting.
            *id = if valid { mask(Replica, id) } else { String::new() };
        }
        if let Some(at) = stats_reset
            && !crate::redact::is_valid_timestamp(at)
        {
            *at = mask(Epoch, at);
        }
    }
}

impl FileIo {
    pub fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        visit(SensitiveKind::FilePath, &self.name);
        crate::redact::visit_database_name(self.database.as_deref(), visit);
        if let Some(replica) = &self.context.replica_id {
            visit(SensitiveKind::Replica, replica);
        }
        if let Some(at) = &self.stats_reset
            && !crate::redact::is_valid_timestamp(at)
        {
            visit(SensitiveKind::Epoch, at);
        }
    }

    pub fn redact_labels(&mut self, selected: &str, mask: impl FnMut(SensitiveKind, &str) -> String) {
        let mut reference = self.reference();
        reference.redact_labels(Some(selected), mask);
        self.apply_labels(reference);
    }

    /// A finding can use only a complete projection bound to the original row.
    pub fn projected(&self, selected: &str, stamps: &StampLookup<'_>) -> Option<Self> {
        let ProjectedFile(reference) = self.reference().projected(Some(selected), stamps)?;
        let mut row = self.clone();
        row.apply_labels(reference);
        Some(row)
    }

    fn apply_labels(&mut self, reference: FileReference) {
        self.name = reference.name;
        self.name_token = reference.name_token;
        self.database = reference.database;
        self.context = reference.context;
        self.stats_reset = reference.stats_reset;
    }
}
