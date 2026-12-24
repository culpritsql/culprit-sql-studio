//! A file's counters are measurements, while its database, replica and reset
//! epoch are part of the population. Compare the latter in the same namespace
//! on an original observation and on its independently replayable shared copy.
use super::{FileIo, FileReference};
use crate::hide_secrets;

/// Keys the files of one scan, whose database can be written in more than one case.
#[derive(Clone, Copy)]
pub struct StorageIdentities<'a> {
    selected: &'a str,
}

impl<'a> StorageIdentities<'a> {
    pub fn new(selected: &'a str) -> Self {
        Self { selected }
    }

    pub fn key(&self, file: &FileReference) -> Option<String> {
        let mut file = file.clone();
        file.share(self.selected);
        file.custody_key()
    }
}

impl FileReference {
    /// The key of a file as a shared copy names it.
    pub fn custody_key(&self) -> Option<String> {
        if !self.context.is_valid() {
            return None;
        }
        let mut file = self.clone();
        file.hide_secrets();
        crate::Digest::json(&file).ok().map(crate::Digest::into_string)
    }

    /// Names the file as the shared scan of the database `selected` does.
    pub fn share(&mut self, selected: &str) {
        if let Some(database) = &mut self.database
            && database.eq_ignore_ascii_case(selected)
        {
            selected.clone_into(database);
        }
        self.hide_secrets();
    }

    fn hide_secrets(&mut self) {
        let Self { name, kind: _, context, database, scope: _, stats_reset, write_operation: _ } = self;
        hide_secrets(std::iter::once(name).chain(database).chain(stats_reset));
        let valid = context.is_valid();
        let super::FileIoContext { read: _, write: _, replica_id } = context;
        if let Some(id) = replica_id
            && !valid
        {
            // Sharing must never turn malformed input into valid latency accounting.
            id.clear();
        }
        hide_secrets(replica_id);
    }
}

impl FileIo {
    pub fn share(&mut self, selected: &str) {
        let mut reference = self.reference();
        reference.share(selected);
        self.name = reference.name;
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
    use crate::{Counter, FileKind};

    fn file(name: &str, kind: FileKind, writes: f64, write_ms: f64) -> FileIo {
        FileIo {
            context: FileIoContext::STORAGE,
            name: name.into(),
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
        native.database = Some("shop".into());
        native.scope = Some(FileScope::Database);
        native.stats_reset = Some("2026-11-12T10:00:00Z".into());
        native.context.replica_id = Some("native-replica-1".into());
        let identities = StorageIdentities::new("shop");
        let key = identities.key(&native.reference()).unwrap();
        let mut shared = native.clone();
        shared.share("shop");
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
