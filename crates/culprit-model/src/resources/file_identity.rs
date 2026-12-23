//! A file's counters are measurements, while its database, replica and reset
//! epoch are part of the population. Compare the latter in the same namespace
//! on an original observation and on its independently replayable shared copy.
use super::{FileIo, FileReference};
use crate::{REDACTED_PLACEHOLDER, RedactionStamps, SensitiveKind, StampLookup};

pub struct StorageIdentities<'a> {
    selected: &'a str,
    stamps: StampLookup<'a>,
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
        Self { selected, stamps: stamps.map_or_else(StampLookup::unstamped, RedactionStamps::lookup) }
    }

    pub fn key(&self, file: &FileReference) -> Option<String> {
        file.clone().projected(Some(self.selected), &self.stamps)?.key()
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
        complete.then_some(ProjectedFile(self))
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

    fn apply_labels(&mut self, reference: FileReference) {
        self.name = reference.name;
        self.name_token = reference.name_token;
        self.database = reference.database;
        self.context = reference.context;
        self.stats_reset = reference.stats_reset;
    }
}

#[cfg(test)]
mod tests {
    use crate::resources::{
        FileIo, FileIoContext, FileScope, FileSize, FileSizeLimit, FileWriteOperation, IoAccounting, StorageIdentities,
    };
    use crate::{Counter, FileKind, RedactionStamps, RedactionToken, SensitiveKind, StampLookup};

    fn file(name: &str, kind: FileKind, writes: f64, write_ms: f64) -> FileIo {
        FileIo {
            context: FileIoContext::STORAGE,
            name: name.into(),
            name_token: None,
            kind,
            database: None,
            reads: 0.0,
            read_ms: None,
            read_bytes: None,
            writes,
            write_ms: Some(write_ms),
            write_bytes: None,
            scope: None,
            stats_reset: None,
            queued_read_ms: None,
            queued_write_ms: None,
            logical_size: None,
            maximum_size: None,
            write_operation: None,
        }
    }

    #[test]
    fn native_file_gauges_and_queued_stalls_do_not_change_source_identity() {
        let file = file("native-data", FileKind::Data, 1000.0, 50_000.0);
        let mut changed = file.clone();
        changed.queued_read_ms = Some(Counter::new(9007199254740993));
        changed.queued_write_ms = Some(Counter::new(0));
        changed.logical_size = Some(FileSize::Bytes { bytes: Counter::new(0) });
        changed.maximum_size = Some(FileSizeLimit::Unlimited);
        assert_eq!(changed.reference().custody_key().unwrap(), file.reference().custody_key().unwrap());
    }

    #[test]
    fn file_identity_survives_sharing_without_collapsing_distinct_paths_or_native_populations() {
        let mut native = file("/data/first/data.db", FileKind::Data, 1000.0, 50_000.0);
        let token = RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap();
        native.name_token = Some(token.clone());
        native.database = Some("shop".into());
        native.scope = Some(FileScope::Database);
        native.stats_reset = Some("2026-11-12T10:00:00Z".into());
        native.context.replica_id = Some("native-replica-1".into());
        let stamps = RedactionStamps::from_entries([((SensitiveKind::FilePath, native.name.clone()), token)].into());
        let identities = StorageIdentities::new("shop", Some(&stamps));
        let key = identities.key(&native.reference()).unwrap();
        let mut shared = native.clone();
        shared.redact_labels("shop", |kind, raw| StampLookup::shared().mask(kind, raw));
        assert_eq!((&shared.name, &shared.database), (&native.name, &native.database));
        assert_eq!(shared.reference().custody_key().unwrap(), key);
        for change in
            ["path", "read-accounting", "write-accounting", "replica", "reset", "scope", "database", "operation"]
        {
            let mut different = native.clone();
            match change {
                "path" => different.name = "/data/other/data.db".into(),
                "read-accounting" => different.context.read = IoAccounting::CachePage,
                "write-accounting" => different.context.write = IoAccounting::Unknown,
                "replica" => different.context.replica_id = Some("native-replica-2".into()),
                "reset" => different.stats_reset = None,
                "scope" => different.scope = Some(FileScope::Server),
                "database" => different.database = Some("other".into()),
                "operation" => different.write_operation = Some(FileWriteOperation::Flush),
                _ => unreachable!(),
            }
            assert_ne!(identities.key(&different.reference()).unwrap(), key, "{change}");
        }
        shared.reads = 50_000.0;
        shared.read_ms = Some(250_000.0);
        shared.writes = 0.0;
        shared.write_ms = None;
        assert_eq!(shared.reference().custody_key().unwrap(), key, "counters do not become file identity");
    }
}
