use super::fixture::{file_row, sequence_row, space_row};
use super::*;
use crate::operations::reads::log;
use crate::operations::storage::{OperationalRows as Facts, OperationalScan, SettledOperation};
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::{Counter, Coverage, DatabaseIdentity, FileKind, SourceState};
use culprit_protocol::CollectionStop;

#[tokio::test]
async fn exact_native_integer_quantities_never_pass_through_a_float_and_all_files_keep_separate_meanings() {
    let group = replace(&space_row(), &[("total", Val::Int(9_007_199_254_740_993)), ("used", Val::Int(0))]);
    let readonly = replace(
        &file_row(),
        &[
            ("is_read_only", Val::Bool(true)),
            ("filegroup_read_only", Val::Bool(true)),
            ("file_state", Val::Int(6)),
            ("file_state_desc", Val::Text("OFFLINE".into())),
            ("used_pages", Val::Null),
        ],
    );
    let mut io = FakeRead::new(vec![Ok(vec![group, readonly])]);
    let Facts::Files { spaces, files, .. } = read(&mut io, Kind::Filegroups, 10).await.unwrap() else { panic!() };
    assert_eq!(spaces.len(), 1);
    assert_eq!(files.len(), 1);
    assert_eq!(spaces[0].space.total_bytes, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(spaces[0].space.used_bytes, Some(Counter::new(0)));
    assert_eq!(files[0].native_state, "6");
    assert_eq!(files[0].is_read_only, Some(true));
    assert!(files[0].used_pages.is_none());
    assert_eq!((io.calls.len(), io.calls[0].parameters.len()), (1, 0));
    assert!(io.calls[0].sql.contains("LEFT JOIN sys.filegroups"));
    assert!(!io.calls[0].sql.contains("physical_name"));
    assert!(!io.calls[0].sql.contains("8192.0"));
    assert_ne!(spaces[0].key, files[0].key().unwrap());
}
#[tokio::test]
async fn sparse_filestream_unknown_and_null_fields_do_not_become_allocated_disk_totals_or_used_zero() {
    use crate::resources::files::StorageFileSizeBasis;
    for (snapshot, native_type, basis) in [
        (Some(false), 2, StorageFileSizeBasis::ContainerUsed),
        (Some(true), 0, StorageFileSizeBasis::SnapshotMaximum),
        (None, 255, StorageFileSizeBasis::Unknown),
    ] {
        let row = replace(
            &file_row(),
            &[
                ("file_type", Val::Int(native_type)),
                ("database_is_snapshot", snapshot.map(Val::Bool).unwrap_or(Val::Null)),
                ("used_pages", Val::Null),
            ],
        );
        let mut io = FakeRead::new(vec![Ok(vec![row])]);
        let Facts::Files { files, .. } = read(&mut io, Kind::Filegroups, 10).await.unwrap() else { panic!() };
        assert_eq!(files[0].size_basis, basis);
        assert!(files[0].used_pages.is_none());
    }
}
#[tokio::test]
async fn malformed_negative_duplicate_empty_or_over_budget_results_fail_without_an_alias_or_retry() {
    for (rows, limit) in [
        (vec![], 10),
        (vec![space_row()], 10),
        (vec![file_row(), file_row()], 10),
        (vec![replace(&file_row(), &[("size_pages", Val::Int(-1))])], 10),
        (vec![space_row(), file_row()], 1),
        (vec![replace(&space_row(), &[("total", Val::Float(9_007_199_254_740_992.0))]), file_row()], 10),
    ] {
        let mut io = FakeRead::new(vec![Ok(rows)]);
        assert!(read(&mut io, Kind::Filegroups, limit).await.is_err());
        assert_eq!(io.calls.len(), 1);
    }
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::ByteLimit,
        CollectionStop::CancellationUnconfirmed,
    ] {
        let mut io = FakeRead::new(vec![Err(ReadError::Stopped(stop))]);
        let error = read(&mut io, Kind::Filegroups, 10).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(io.calls.len(), 1);
    }
}

#[tokio::test]
async fn a_file_without_a_size_is_left_out_and_one_without_its_used_pages_stays() {
    let file = |id, column, pages| replace(&file_row(), &[("native_id", Val::Int(id)), (column, Val::Int(pages))]);
    let rows = vec![space_row(), file(1, "used_pages", 64), file(2, "used_pages", -1), file(3, "size_pages", -1)];
    let mut io = FakeRead::new(vec![Ok(rows)]);
    let facts = read(&mut io, Kind::Filegroups, 10).await.unwrap();
    let Facts::Files { spaces, files, .. } = &facts else { panic!() };
    assert_eq!(spaces.len(), 1);
    let used = files.iter().map(|file| (file.file_id.as_str(), file.used_pages)).collect::<Vec<_>>();
    assert_eq!(used, [("1", Some(Counter::new(64))), ("2", None)]);
    let source = &crate::operations::storage::FILE_CAPACITY;
    let coverage = culprit_model::StateSourceCoverage::collected(source.name.into(), facts.row_count() as u32)
        .with_unread_counts(facts.unread_counts().to_vec());
    assert!(coverage.is_valid() && !coverage.fully_observed());
    let message = coverage.unread_counts_message().unwrap().render();
    assert!(message.contains("used_pages") && message.contains("size_pages"), "{message}");
}

#[tokio::test]
async fn native_profile_and_canonical_admission_share_one_classification_and_reject_ineligible_usage() {
    for (native_type, native_state) in [(1, 0), (2, 0), (0, 6), (255, 0)] {
        let row = replace(&file_row(), &[("file_type", Val::Int(native_type)), ("file_state", Val::Int(native_state))]);
        let mut io = FakeRead::new(vec![Ok(vec![row])]);
        let error = read(&mut io, Kind::Filegroups, 10).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
        assert_eq!(io.calls.len(), 1);
    }
    for sparse in [None, Some(false), Some(true)] {
        let row = replace(
            &file_row(),
            &[
                ("database_is_snapshot", Val::Null),
                ("is_sparse", sparse.map(Val::Bool).unwrap_or(Val::Null)),
                ("used_pages", Val::Null),
            ],
        );
        let mut io = FakeRead::new(vec![Ok(vec![row])]);
        let Facts::Files { files, .. } = read(&mut io, Kind::Filegroups, 10).await.unwrap() else { panic!() };
        assert_eq!(files[0].kind, FileKind::Data);
        assert_eq!(files[0].size_basis, crate::resources::files::StorageFileSizeBasis::Unknown);
        assert_eq!(files[0].is_sparse, sparse);
        assert!(files[0].database_is_snapshot.is_none() && files[0].is_valid());
        assert_eq!(io.calls.len(), 1);
    }
}

#[test]
fn complete_select_builders_preserve_all_existing_native_dispatch_bytes() {
    for (kind, original) in
        [(Kind::Log, log::query(Kind::Log)), (Kind::TempLog, log::query(Kind::TempLog)), (Kind::Temp, TEMP_SQL.into())]
    {
        assert_eq!(kind.sql(), format!("{original} OPTION(MAXDOP 1)"), "{kind:?}");
        assert_eq!(kind.sql().matches("OPTION(MAXDOP 1)").count(), 1, "{kind:?}: one complete serial SELECT");
    }
}

/// The scan runs also while query memory is short.
#[test]
fn files_and_sequences_are_read_without_query_memory() {
    for kind in [Kind::Filegroups, Kind::Sequences] {
        let sql = kind.sql();
        for costly in ["GROUP BY", "DISTINCT", "OVER(", "HASH"] {
            assert!(!sql.contains(costly), "{kind:?}: {costly}");
        }
        for order in sql.split("ORDER BY ").skip(1) {
            let columns = order.split(' ').next().unwrap();
            assert!(
                sql.contains(&format!("PRIMARY KEY({columns})")),
                "{kind:?}: no table is in the order of {columns}"
            );
        }
        assert_eq!(sql.matches("UNION").count(), sql.matches("UNION ALL").count(), "a plain UNION sorts");
        for statement in sql.split(';').filter(|part| part.contains(" JOIN ") || part.contains("APPLY(")) {
            assert!(
                statement.ends_with("OPTION(LOOP JOIN,MAXDOP 1)")
                    || statement.ends_with("OPTION(LOOP JOIN,MAXDOP 1,OPTIMIZE FOR(@every=1))"),
                "{kind:?}: the server may choose a hash: {statement}"
            );
        }
    }
}

/// Somebody with thousands of tables has to see that the list isn't whole. What is left out can also run out one day.
#[tokio::test]
async fn a_list_of_sequences_that_was_cut_says_how_many_there_are() {
    let listed = |id: i64, all: i64| {
        let changes = [("native_id", Val::Text(format!("identity:{id}:1"))), (ALL_SEQUENCES, Val::Int(all))];
        replace(&sequence_row(), &changes)
    };
    for (all, words) in [(2, None), (4_812, Some("Culprit read 2 of the 4,812 rows"))] {
        let mut io = FakeRead::new(vec![Ok(vec![listed(1, all), listed(2, all)])]);
        let read = read(&mut io, Kind::Sequences, 2).await.unwrap();
        assert_eq!(io.calls[0].parameters, [SqlParameter::Integer(2)], "the server itself keeps the first ones");
        assert!(read.require_source(Kind::Sequences.source().name).is_ok());
        assert!(read.require_source(Kind::Filegroups.source().name).is_err());
        let mut coverage = Coverage::default();
        match read.part() {
            Some(part) => coverage.lacks(Kind::Sequences.source(), 2, part),
            None => coverage.completed(Kind::Sequences.source(), 2),
        }
        let said = coverage.outcomes().remove(0).reason.map(|reason| reason.to_string());
        assert!(said.as_deref().unwrap_or_default().starts_with(words.unwrap_or_default()), "{said:?}");
        assert_eq!(said.is_some(), words.is_some());
    }
    let mut fewer = FakeRead::new(vec![Ok(vec![listed(1, 1), listed(2, 1)])]);
    assert!(
        read(&mut fewer, Kind::Sequences, 2).await.is_err(),
        "nobody can trust a list with more rows than there are"
    );
    let mut nothing = FakeRead::new(vec![Ok(vec![])]);
    assert_eq!(read(&mut nothing, Kind::Sequences, 2).await.unwrap().row_count(), 0);
    let mut no_room = FakeRead::new(vec![]);
    assert!(read(&mut no_room, Kind::Sequences, 0).await.is_err());
    assert!(no_room.calls.is_empty());
}

/// Each read of a scan counts on its own, so a sequence near its end is also found if the files couldn't be read.
#[tokio::test]
async fn a_scan_keeps_its_sequences_without_the_files() {
    let source = Kind::Sequences.source();
    let rows = read(&mut FakeRead::new(vec![Ok(vec![sequence_row()])]), Kind::Sequences, 2).await;
    let scan = OperationalScan {
        target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
        context: Err(CollectionStop::SourceUnavailable.error()),
        read_complete: true,
        reads: vec![SettledOperation { source, result: rows }],
        suspect_pages: None,
        coverage: Coverage::default(),
    };
    let found = scan.into_evidence();
    assert_eq!(found.sequences.iter().map(|sequence| sequence.name.as_str()).collect::<Vec<_>>(), ["dbo.items.id"]);
    let said = found.coverage.outcomes().into_iter().find(|outcome| outcome.source == source.name).unwrap();
    assert_eq!((said.state, said.reason), (SourceState::Collected, None));
}

#[tokio::test]
async fn file_snapshot_basis_uses_original_catalog_name_without_filtering_or_adding_native_file_work() {
    let mut native = FakeRead::new(vec![Ok(vec![space_row(), file_row()])]);
    let files = read(&mut native, Kind::Filegroups, 10).await.unwrap();
    assert_eq!(files.row_count(), 2);
    assert_eq!(native.calls.len(), 1);
    let sql = &native.calls[0].sql;
    assert!(sql.starts_with(crate::database_identity::catalog::BINDING));
    assert!(sql.contains("FROM sys.databases WHERE name=@culprit_catalog_current_name OPTION(MAXDOP 1)"));
    assert!(sql.contains("@culprit_catalog_current_name AS database_name,@culprit_catalog_current_id AS database_id"));
    assert!(sql.contains("FROM sys.database_files"));
    assert!(!sql.contains("WHERE database_id=DB_ID()"));
    assert_eq!(native.calls[0].limit, 11);
}
