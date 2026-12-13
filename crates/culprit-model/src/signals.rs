//! Portable signal counter points and file-log merge helpers.

use crate::error_detail::CollectionStop;
use crate::resources::{FileIo, FileReference};
use crate::{FileKind, Result};

/// Stable only for a complete shared file reference. Raw files need the snapshot's storage identities.
pub fn file_reference_key(file: &FileReference) -> Result<String> {
    file.custody_key().ok_or_else(|| CollectionStop::InvalidPage.error())
}

/// Comparable pieces of the same log share counters and accounting. Keep individual file identities separately.
pub fn merge_logs(files: &[FileIo]) -> Vec<FileIo> {
    merge_logs_with(files, |_| None)
}

/// Merge comparable log files, optionally applying an engine-supplied aggregate label when multiple files combine.
pub fn merge_logs_with(files: &[FileIo], merged_label: impl Fn(&str) -> Option<&'static str>) -> Vec<FileIo> {
    let mut out: Vec<FileIo> = Vec::new();
    for file in files {
        if file.kind != FileKind::Log {
            out.push(file.clone());
            continue;
        }
        if let Some(log) = out.iter_mut().find(|log| log.same_log(file)) {
            log.merge_log(file);
            if let Some(label) = merged_label(&log.name) {
                log.name = label.into();
                log.name_token = None;
            }
        } else {
            out.push(file.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{file_reference_key, merge_logs, merge_logs_with};
    use crate::resources::{
        FileIo, FileIoContext, FileScope, FileSize as PortableFileSize, FileSizeLimit as PortableFileSizeLimit,
        FileWriteOperation, IoAccounting, merged_from,
    };
    use crate::{Counter, FileKind, RedactionToken};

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
    fn comparable_log_files_add_up_to_one_log_and_apply_caller_label() {
        let files = vec![
            file("log-segment-10", FileKind::Log, 600.0, 3.0),
            file("log-segment-11", FileKind::Log, 900.0, 6.0),
            file("shop/orders.dat", FileKind::Data, 10.0, 1.0),
        ];
        let merged = merge_logs_with(&files, |name| name.starts_with("log-segment-").then_some("transaction log"));
        let log = merged.iter().find(|f| f.kind == FileKind::Log).unwrap();
        assert_eq!((log.name.as_str(), log.writes, log.write_ms), ("transaction log", 1_500.0, Some(9.0)));
        assert_eq!(merged.len(), 2);
        // What it was made of, by the names the snapshot gives them.
        assert_eq!(merged_from(log, &files), [files[0].reference(), files[1].reference()]);
        let data = merged.iter().find(|f| f.kind == FileKind::Data).unwrap();
        assert_eq!(merged_from(data, &files), [data.reference()]);
    }

    #[test]
    fn merging_an_untimed_log_file_cannot_dilute_the_known_latency() {
        let timed = file("log-a", FileKind::Log, 1000.0, 50_000.0);
        let untimed = FileIo { write_ms: None, ..file("log-b", FileKind::Log, 9000.0, 0.0) };
        let merged = merge_logs(&[timed, untimed]);
        assert_eq!(merged[0].writes, 10_000.0);
        assert_eq!(merged[0].avg_write_ms(), None, "the missing timings are unknown, not zero");
    }

    #[test]
    fn merged_logs_keep_exact_governance_totals_and_withhold_independent_file_capacities() {
        let mut first = file("log-a", FileKind::Log, 1000.0, 50_000.0);
        first.queued_read_ms = Some(Counter::new(9007199254740993));
        first.queued_write_ms = Some(Counter::new(0));
        first.logical_size = Some(PortableFileSize::Bytes { bytes: Counter::new(8192) });
        first.maximum_size = Some(PortableFileSizeLimit::NoGrowth);
        assert_eq!(merge_logs(&[first.clone()]), [first.clone()], "one file retains its own settings");
        let mut second = first.clone();
        second.name = "log-b".into();
        second.queued_read_ms = Some(Counter::new(2));
        second.maximum_size = Some(PortableFileSizeLimit::Unlimited);
        let merged = merge_logs(&[first.clone(), second.clone()]);
        assert_eq!(merged[0].queued_read_ms, Some(Counter::new(9007199254740995)));
        assert_eq!(merged[0].queued_write_ms, Some(Counter::new(0)));
        assert_eq!(merged[0].logical_size, None);
        assert_eq!(merged[0].maximum_size, None, "one file's maximum cannot describe the log aggregate");
        assert_eq!(merged[0].avg_write_ms(), Some(50.0), "governance counters do not alter measured latency");
        for (left, right) in [(Some("1"), None), (Some("18446744073709551615"), Some("1"))] {
            first.queued_read_ms = left.and_then(|value| value.parse::<u64>().ok()).map(Counter::new);
            second.queued_read_ms = right.and_then(|value| value.parse::<u64>().ok()).map(Counter::new);
            assert_eq!(merge_logs(&[first.clone(), second.clone()])[0].queued_read_ms, None);
        }
    }

    #[test]
    fn native_file_gauges_and_queued_stalls_do_not_change_source_identity() {
        let mut file = file("native-data", FileKind::Data, 1000.0, 50_000.0);
        file.name_token = Some(RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap());
        assert!(file_reference_key(&file.reference()).is_err());
        file.name = file.name_token.as_ref().unwrap().as_str().into();
        let mut changed = file.clone();
        changed.queued_read_ms = Some(Counter::new(9007199254740993));
        changed.queued_write_ms = Some(Counter::new(0));
        changed.logical_size = Some(PortableFileSize::Bytes { bytes: Counter::new(0) });
        changed.maximum_size = Some(PortableFileSizeLimit::Unlimited);
        assert_eq!(file_reference_key(&changed.reference()).unwrap(), file_reference_key(&file.reference()).unwrap());
    }

    #[test]
    fn file_identity_survives_sharing_without_collapsing_distinct_paths_or_native_populations() {
        let mut native = file("/private/first/data.db", FileKind::Data, 1000.0, 50_000.0);
        assert!(file_reference_key(&native.reference()).is_err());
        let token = |byte: &str| RedactionToken::parse(&format!("redacted-{}", byte.repeat(64))).unwrap();
        native.name_token = Some(token("a"));
        native.database = Some("shop".into());
        native.scope = Some(FileScope::Database);
        native.stats_reset = Some("2026-11-12T10:00:00Z".into());
        native.context.replica_id = Some("native-replica-1".into());
        use crate::{RedactionStamps, SensitiveKind, StampLookup, resources::StorageIdentities};
        assert!(file_reference_key(&native.reference()).is_err());
        assert!(StorageIdentities::new("shop", None).key(&native.reference()).is_none());
        let stamps = RedactionStamps::from_entries(
            [
                ((SensitiveKind::FilePath, native.name.clone()), token("a")),
                ((SensitiveKind::FilePath, "/private/other/data.db".into()), token("b")),
                ((SensitiveKind::DatabaseName, "shop".into()), token("c")),
                ((SensitiveKind::DatabaseName, "other".into()), token("d")),
                ((SensitiveKind::Replica, "native-replica-1".into()), token("e")),
                ((SensitiveKind::Replica, "native-replica-2".into()), token("f")),
            ]
            .into(),
        );
        let identities = StorageIdentities::new("shop", Some(&stamps));
        let key = identities.key(&native.reference()).unwrap();
        let mut shared = native.projected("shop", &stamps.lookup()).unwrap();
        let wire = serde_json::to_string(&shared).unwrap();
        for private in ["/private/", "shop", "native-replica"] {
            assert!(!wire.contains(private));
        }
        assert_eq!(file_reference_key(&shared.reference()).unwrap(), key);
        shared = serde_json::from_str::<FileIo>(&wire).unwrap().projected("shop", &StampLookup::shared()).unwrap();
        assert_eq!(file_reference_key(&shared.reference()).unwrap(), key, "sharing is idempotent");
        for private in ["name", "database", "replica", "reset"] {
            let mut partial = shared.reference();
            match private {
                "name" => partial.name = native.name.clone(),
                "database" => partial.database = native.database.clone(),
                "replica" => partial.context.replica_id = native.context.replica_id.clone(),
                "reset" => partial.stats_reset = Some("private-reset".into()),
                _ => unreachable!(),
            }
            assert!(file_reference_key(&partial).is_err(), "{private}");
        }
        for change in
            ["path", "read-accounting", "write-accounting", "replica", "reset", "scope", "database", "operation"]
        {
            let mut different = native.clone();
            match change {
                "path" => {
                    different.name = "/private/other/data.db".into();
                    different.name_token = Some(token("b"));
                }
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
        assert_eq!(file_reference_key(&shared.reference()).unwrap(), key, "counters do not become file identity");
    }
}
