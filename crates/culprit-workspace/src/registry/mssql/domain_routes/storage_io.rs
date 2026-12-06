use culprit_core::{Observation, facts::mssql::bind_file_io};
use culprit_model::{
    Counter, FileKind, ResetMarker,
    resources::{FileIoContext, FileIoCounters, FileScope, FileSize, FileSizeLimit, IoAccounting},
};

fn base_file_io() -> FileIoCounters {
    FileIoCounters {
        native_database_id: "2".into(),
        database: Some("shop".into()),
        file_id: "1".into(),
        native_name: Some("shop_data".into()),
        native_type: Some("0".into()),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        scope: FileScope::Database,
        reset: ResetMarker::Unknown,
        reads: "10".into(),
        read_ms: Some("40".into()),
        queued_read_ms: Some("9007199254740993".into()),
        read_bytes: Some("9007199254740993".into()),
        writes: "20".into(),
        write_ms: Some("1800".into()),
        queued_write_ms: Some("0".into()),
        write_bytes: Some("16384".into()),
        logical_size: Some(FileSize::Bytes { bytes: Counter::new(131_072) }),
        maximum_size: Some(FileSizeLimit::Unlimited),
        size_on_disk_bytes: Some("8192".into()),
        sample_uptime_ms: Some("60000".into()),
    }
}

#[test]
fn bind_file_io_preserves_native_keys_sentinels_zero_io_hyperscale_and_rbpex_cache() {
    let raw = bind_file_io(vec![base_file_io()]);
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].key, "2:1");
    assert!(raw[0].is_valid());

    for (logical_size, maximum_size) in [
        (Some(FileSize::NotApplicable), Some(FileSizeLimit::NoGrowth)),
        (None, None),
        (
            Some(FileSize::Bytes { bytes: Counter::new(8192) }),
            Some(FileSizeLimit::Bytes { bytes: Counter::new(2_199_023_255_552) }),
        ),
        (Some(FileSize::Bytes { bytes: Counter::new(17_592_186_036_224) }), Some(FileSizeLimit::Unlimited)),
    ] {
        let mut row = base_file_io();
        row.logical_size = logical_size;
        row.maximum_size = maximum_size;
        assert!(bind_file_io(vec![row]).iter().all(Observation::is_valid));
    }

    let mut tempdb = base_file_io();
    tempdb.database = Some("tempdb".into());
    tempdb.kind = FileKind::Temp;
    tempdb.scope = FileScope::Server;
    let mut zero_io = base_file_io();
    zero_io.file_id = "2".into();
    zero_io.reads = "0".into();
    zero_io.writes = "0".into();
    let paired = bind_file_io(vec![tempdb, zero_io]);
    assert_eq!(paired.len(), 2);
    assert!(paired.iter().all(Observation::is_valid));

    use IoAccounting::*;
    for (read, write) in [
        (PageServerResponse, Simulated),
        (Unknown, LogServiceWrite),
        (ReplicaLogAccounting, ReplicaLogAccounting),
        (Unknown, Unknown),
    ] {
        let mut hyperscale = base_file_io();
        hyperscale.context =
            FileIoContext { read, write, replica_id: Some("91487244-730d-4b83-8e49-d482241c7288".into()) };
        assert!(bind_file_io(vec![hyperscale]).iter().all(Observation::is_valid));
    }

    let mut cache = base_file_io();
    cache.native_database_id = "0".into();
    cache.file_id = "0".into();
    cache.database = None;
    cache.native_name = None;
    cache.native_type = None;
    cache.kind = FileKind::Other;
    cache.scope = FileScope::Server;
    cache.logical_size = None;
    cache.maximum_size = None;
    cache.context = FileIoContext { read: IoAccounting::CachePage, write: IoAccounting::Unknown, replica_id: None };
    let bound_cache = bind_file_io(vec![cache]);
    assert_eq!(bound_cache[0].key, "0:0");
    assert!(bound_cache[0].is_valid());
}
