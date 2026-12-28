mod tempdb_log;

use super::*;
use crate::{resources::space::read::StoragePoint, test_support::storage};
use culprit_model::{DatabaseIdentity, ErrorCode, FileKind};
use culprit_protocol::{NativeReadContext, SourcePartition};

fn target() -> CollectionTarget {
    DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into()
}

fn context() -> ObservationReadContext {
    ObservationReadContext::Native {
        context: Box::new(NativeReadContext {
            target: target(),
            partition: SourcePartition::Target,
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            database_writable: Some(true),
        }),
    }
}

fn log_space() -> MssqlOperationalSpace {
    MssqlOperationalSpace {
        kind: FileKind::Log,
        population: StoragePopulation::DatabaseTransactionLog,
        observed_at: "2026-01-01T00:00:00Z".into(),
        database: Some("shop".into()),
        scope: FileScope::Database,
        native_name: None,
        total_bytes: Some(Counter::new(1_048_576)),
        used_bytes: Some(Counter::new(524_288)),
        limit_bytes: None,
        growth_enabled: Some(true),
        reuse_wait: Some("NOTHING".into()),
        parts: vec![],
    }
}

/// A complete read of these sources, with `rows` log files from the first of them.
fn read(sources: &[StateSourceCoverage], rows: usize) -> StorageReport {
    let space = log_space();
    let keys = (0..rows).map(|n| n.to_string()).collect::<Vec<_>>();
    let rows = keys.iter().map(|key| StorageObservationRow {
        source: "log-space",
        key,
        row: StorageRow::OperationalSpace(&space),
    });
    render(target(), context(), sources, &rows.collect::<Vec<_>>(), true, None).unwrap()
}

#[test]
fn a_storage_read_names_each_of_its_own_sources_once() {
    use crate::pressure_checks::allocation::{FILE_CAPACITY_SOURCE, LOG_CAPACITY_SOURCE};
    let accepted = |target: CollectionTarget, sources: &[StateSourceCoverage], rows: &[&str]| {
        let space = log_space();
        let rows = rows
            .iter()
            .map(|&source| Some(StorageObservationRow { source, key: "1", row: StorageRow::OperationalSpace(&space) }));
        crate::resources::space::read::is_valid(&target, &context(), sources, rows, true)
    };
    let collected = |source: &str, rows| StateSourceCoverage::collected(source.into(), rows);
    let own = collected(LOG_CAPACITY_SOURCE, 1);
    assert!(accepted(target(), std::slice::from_ref(&own), &[LOG_CAPACITY_SOURCE]));
    assert!(accepted(target(), &[own.clone(), collected(FILE_CAPACITY_SOURCE, 0)], &[LOG_CAPACITY_SOURCE]));
    assert!(!accepted(target(), &[], &[]));
    assert!(!accepted(target(), &[own.clone(), own.clone()], &[LOG_CAPACITY_SOURCE]));
    assert!(!accepted(target(), &[own.clone(), collected("another-source", 0)], &[LOG_CAPACITY_SOURCE]));
    let mut damaged = own.clone();
    damaged.complete_scope = false;
    assert!(!accepted(target(), &[damaged], &[LOG_CAPACITY_SOURCE]), "it can't be collected and incomplete");
    assert!(!accepted(target(), std::slice::from_ref(&own), &[]), "a row is missing from a finished read");
    assert!(!accepted(target(), std::slice::from_ref(&own), &[FILE_CAPACITY_SOURCE]));
    let another = DatabaseIdentity::server(crate::ID, "orders", "sql.internal", 1433, None).into();
    assert!(!accepted(another, &[own], &[LOG_CAPACITY_SOURCE]));
}

#[test]
fn a_source_that_could_not_be_read_is_not_an_empty_one() {
    let log = |rows| StateSourceCoverage::collected("log-space".into(), rows);
    let denied = |source: &str| StateSourceCoverage::unavailable(source.into(), ErrorCode::PermissionDenied, None);
    let absent = |source: &str| StateSourceCoverage::not_applicable(source.into());
    for (sources, rows, state) in [
        (vec![log(1)], 1, SourceState::Collected),
        (vec![log(0)], 0, SourceState::Empty),
        (vec![log(1), denied("file-space")], 1, SourceState::Partial),
        (vec![log(1), absent("file-space")], 1, SourceState::Collected),
        (vec![denied("log-space"), denied("file-space")], 0, SourceState::Unavailable),
        (vec![absent("log-space"), absent("file-space")], 0, SourceState::NotApplicable),
        (vec![absent("log-space"), denied("file-space")], 0, SourceState::Partial),
    ] {
        let report = read(&sources, rows);
        assert_eq!(report.source_state, state, "{sources:?}");
        let recorded = report.summary == t!("view.storage.summary.recorded");
        assert_eq!(recorded, rows > 0, "{sources:?}");
    }
}

#[test]
fn a_report_that_shows_only_the_first_files_says_so() {
    for (rows, cut) in [(MAX_STORAGE_ENTRIES, false), (MAX_STORAGE_ENTRIES + 1, true)] {
        let report = read(&[StateSourceCoverage::collected("log-space".into(), rows as u32)], rows);
        assert_eq!(report.presented_rows as usize, MAX_STORAGE_ENTRIES);
        assert_eq!(report.entries_limited, cut);
        assert_eq!(report.limitations.contains(&t!("view.storage.limit.presentation")), cut);
    }
}

#[test]
fn renders_database_log_and_partial_read_limitations() {
    let space = log_space();
    let coverage = StateSourceCoverage::collected("log-space".into(), 2);
    let report = render(
        target(),
        context(),
        &[coverage],
        &[StorageObservationRow { source: "log-space", key: "k1", row: StorageRow::OperationalSpace(&space) }],
        false,
        None,
    )
    .unwrap();
    assert_eq!(report.source_state, SourceState::Partial);
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].title, t!("view.storage.population.log"));
    assert!(report.limitations.contains(&t!("view.storage.limit.read")));
}

#[test]
fn exact_quantities_zero_unknown_and_native_size_populations_are_not_summed_or_graded() {
    let mut read = storage::read();
    let StoragePoint::DatabaseFile(file) = &mut read.observations[1].body else { panic!() };
    file.used_pages = None;
    file.native_type = "2".into();
    file.kind = culprit_model::FileKind::Other;
    file.type_description = Some("FILESTREAM".into());
    file.size_basis = StorageFileSizeBasis::ContainerUsed;
    let report = explain(&read).unwrap();
    assert_eq!(report.entries.len(), 2);
    assert_eq!(
        report.entries[0].fields.iter().find(|f| f.key == "total_bytes").unwrap().value.as_deref(),
        Some("9007199254740993")
    );
    assert_eq!(report.entries[0].fields.iter().find(|f| f.key == "used_bytes").unwrap().value.as_deref(), Some("0"));
    assert!(report.entries[1].fields.iter().find(|f| f.key == "used_pages").unwrap().value.is_none());
    assert_eq!(report.entries[1].explanation, t!("view.storage.basis.container"));
    assert!(serde_json::to_value(report).unwrap().get("severity").is_none());
}

#[test]
fn original_native_count_partial_bodies_and_oversized_declared_counts_remain_distinct() {
    let mut read = storage::read();
    read.observations.remove(0);
    read.read_complete = false;
    let report = explain(&read).unwrap();
    assert_eq!(report.native_rows, 2);
    assert_eq!(report.observed_rows, 1);
    assert_eq!(report.source_state, SourceState::Partial);
    assert_eq!(report.native_sources[0].records, 2);
    read.sources[0].records = u32::MAX;
    assert!(!read.is_valid());
    assert!(explain(&read).is_err());
}

#[test]
fn a_saved_file_cannot_advertise_a_size_meaning_or_usage_its_native_fields_do_not_support() {
    for change in ["filestream", "snapshot", "unavailable_snapshot", "offline_usage"] {
        let mut read = storage::read();
        let StoragePoint::DatabaseFile(file) = &mut read.observations[1].body else { panic!() };
        match change {
            "filestream" => {
                file.native_type = "2".into();
                file.kind = culprit_model::FileKind::Other;
                file.used_pages = None;
            }
            "snapshot" => file.database_is_snapshot = Some(true),
            "unavailable_snapshot" => {
                file.database_is_snapshot = None;
                file.is_sparse = Some(true);
            }
            _ => file.native_state = "6".into(),
        }
        let saved = serde_json::to_vec(&read).unwrap();
        let restored: StorageRead = serde_json::from_slice(&saved).unwrap();
        assert!(explain(&restored).is_err(), "{change}");
    }
}
