use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use crate::{
    pressure_checks::allocation::LOG_CAPACITY_SOURCE,
    resources::{
        files::{MssqlDatabaseFile, StorageFileSizeBasis},
        space::{
            MssqlOperationalSpace, StoragePopulation,
            read::{StoragePoint, StorageSample},
        },
    },
};
use culprit_model::{Counter, FileKind, LocalizedText, StateSourceCoverage, resources::FileScope};
use culprit_protocol::ObservationReadContext;

const AT: &str = "2020-01-01T00:00:00.5Z";

fn file(id: u32, [size, used, growth]: [u64; 3], maximum: i64) -> StorageSample {
    let file = MssqlDatabaseFile {
        native_object: "sys.database_files".into(),
        kind: FileKind::Data,
        size_basis: StorageFileSizeBasis::Allocated,
        page_size_bytes: MssqlDatabaseFile::PAGE_SIZE_BYTES,
        observed_at: AT.into(),
        database: "orders".into(),
        native_database_id: "5".into(),
        file_id: id.to_string(),
        file_guid: None,
        native_type: "0".into(),
        type_description: Some("ROWS".into()),
        native_state: "0".into(),
        state_description: Some("ONLINE".into()),
        data_space_id: "1".into(),
        logical_name: format!("data-{id}"),
        size_pages: Counter::new(size),
        maximum_size_pages: maximum.to_string(),
        growth: Counter::new(growth),
        growth_is_percent: Some(false),
        is_read_only: Some(false),
        filegroup_read_only: Some(false),
        is_sparse: Some(false),
        database_is_snapshot: Some(false),
        used_pages: Some(Counter::new(used)),
    };
    StorageSample {
        source: FILE_CAPACITY_SOURCE.into(),
        key: file.key().unwrap(),
        body: StoragePoint::DatabaseFile(Box::new(file)),
    }
}

/// A file whose used pages nobody could read.
fn unreadable(id: u32) -> StorageSample {
    let mut sample = file(id, [100, 0, 64], 1000);
    let StoragePoint::DatabaseFile(file) = &mut sample.body else { unreachable!() };
    file.used_pages = None;
    sample
}

/// Space that grows until the disk is full.
fn space(source: &str, key: &str, population: StoragePopulation, [total, used]: [u64; 2]) -> StorageSample {
    let kind = if source == LOG_CAPACITY_SOURCE { FileKind::Log } else { FileKind::Data };
    let space = MssqlOperationalSpace {
        kind,
        population,
        observed_at: AT.into(),
        database: Some("orders".into()),
        scope: FileScope::Database,
        native_name: None,
        total_bytes: Some(Counter::new(total)),
        used_bytes: Some(Counter::new(used)),
        limit_bytes: None,
        growth_enabled: Some(true),
        reuse_wait: (kind == FileKind::Log).then(|| "LOG_BACKUP".into()),
        parts: vec![],
    };
    StorageSample { source: source.into(), key: key.into(), body: StoragePoint::OperationalSpace(space) }
}

fn log() -> StorageSample {
    space(LOG_CAPACITY_SOURCE, "database", StoragePopulation::DatabaseTransactionLog, [4096, 1024])
}

fn report(observations: Vec<StorageSample>) -> StorageReport {
    let context = context();
    let sources = [FILE_CAPACITY_SOURCE, LOG_CAPACITY_SOURCE].map(|source| {
        let rows = observations.iter().filter(|row| row.source == source).count();
        StateSourceCoverage::collected(source.into(), rows as u32)
    });
    explain(&StorageRead {
        target: context.target.clone(),
        context: ObservationReadContext::Native { context: Box::new(context) },
        sources: sources.to_vec(),
        observations,
        read_complete: true,
    })
    .unwrap()
}

#[test]
fn of_many_files_the_fullest_come_first_and_those_that_nobody_can_compare_come_last() {
    let filegroup = StoragePopulation::WritableOnlineDataFilegroups;
    let report = report(vec![
        unreadable(6),
        log(),
        space(FILE_CAPACITY_SOURCE, "filegroup:1", filegroup, [1000, 990]),
        // It has room for ten times as much.
        file(4, [100, 90, 64], 1000),
        // It can't grow, whatever its limit says.
        file(3, [100, 10, 0], -1),
        file(5, [100, 95, 64], 100),
    ]);
    let keys = report.entries.iter().map(|entry| entry.observation_key.as_str()).collect::<Vec<_>>();
    assert_eq!(keys, ["file:5", "file:3", "file:4", "filegroup:1", "database", "file:6"]);
}

#[test]
fn a_scan_prints_how_full_the_first_files_are_and_leaves_the_catalog_to_the_json() {
    let files = (1..=9).map(|id| file(id, [100, u64::from(id) * 10, 64], 100)).chain([log()]).collect();
    let report = report(files);
    let text = text(&report);
    for shown in ["data-9", "data-8", "data-7", &t!("view.storage.field.maximum_size_pages")] {
        assert!(text.contains(shown), "{shown}: {text}");
    }
    let counts = t!("view.wait_counters.cli.counts", native = "10", observed = "10", presented = "10", printed = "3");
    assert!(text.contains(&counts), "{text}");
    for left_out in ["data-6", &t!("view.storage.field.is_sparse"), &t!("view.storage.field.native_type")] {
        assert!(!text.contains(left_out), "{left_out}: {text}");
    }
    let files = report.file_summary.as_ref().unwrap();
    assert!(files.fields.iter().all(|field| text.contains(&field.label)), "{text}");

    let value = shown(&report, redacted_policy());
    let entries = value["entries"].as_array().unwrap();
    assert_eq!((entries.len(), &value["entries_available"]), (ENTRY_LIMIT, &json!(10)));
    assert_eq!(value["entries_limited"], true);
    assert_eq!(entries[0]["fields"].as_array().unwrap().len(), report.entries[0].fields.len());
}

#[test]
fn a_log_says_what_keeps_it_from_shrinking_and_a_file_does_not_name_a_wait_it_cannot_have() {
    let wait = t!("view.storage.field.reuse_wait");
    let of_the_log = text(&report(vec![log()]));
    assert!(of_the_log.contains(&wait) && of_the_log.contains("LOG_BACKUP"), "{of_the_log}");
    let filegroup = StoragePopulation::WritableOnlineDataFilegroups;
    let of_a_filegroup = text(&report(vec![space(FILE_CAPACITY_SOURCE, "filegroup:1", filegroup, [1000, 990])]));
    assert!(!of_a_filegroup.contains(&wait), "{of_a_filegroup}");
}

#[test]
fn an_answer_names_the_row_of_each_entry_and_keeps_the_server_s_own_words_back() {
    let mut report = report(vec![file(1, [100, 95, 64], 100)]);
    report.sources[0].reason = Some(LocalizedText::engine("the words of the server"));
    let redacted = shown(&report, redacted_policy());
    assert_eq!(redacted["entries"][0]["source"], FILE_CAPACITY_SOURCE);
    assert_eq!(redacted["entries"][0]["observation_key"], "file:1");
    assert!(redacted["sources"][0]["reason"].is_null());
    assert_eq!(shown(&report, granted_policy())["sources"][0]["reason"], "the words of the server");
}
