use super::fixture::{authority, native_platform, pressure};
use crate::activity::reads::held::database_context::fixture::epoch_fields;
use crate::database_identity::acquisition::DatabaseAcquisition;
use crate::resources::reads::history::fixture::instance_pressure_row;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use crate::session::{ReadError, ReadResult, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{ErrorCode, error::SourceRefusal};
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::{CollectionStop, QueryIdGeneration, SourceShutdown};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

fn initial(edition: i64, identity: NativeRow) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut rows = vec![Ok(vec![native_platform(edition)])];
    if edition != 5 {
        rows.push(Ok(vec![crate::instance::fixture::epoch(100)]));
    }
    rows.push(Ok(vec![identity]));
    rows
}
#[tokio::test]
async fn acquired_owner_is_local_and_does_not_change_the_logical_history_namespace() {
    for edition in [2, 3, 4, 5, 8] {
        let mut rows = initial(edition, authority(edition));
        rows.push(Ok(vec![if edition == 5 { pressure() } else { instance_pressure_row() }]));
        let mut reader = FakeRead::new(rows);
        let acquisition = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        let owner = acquisition.owner().unwrap();
        assert!(owner.has_qualified_local_owner());
        assert_eq!(owner.database_writable, Some(true));
        assert_eq!(owner.target, acquisition.target());
        assert_eq!(owner.target.database().unwrap().incarnation.is_some(), edition == 5);
        acquisition.admit(&mut reader).await.unwrap();
        let pressure = &reader.calls.last().unwrap().sql;
        assert_eq!(pressure.contains("sys.dm_db_resource_stats"), edition == 5);
        assert_eq!(pressure.contains("sys.dm_os_schedulers"), edition != 5);
        assert_eq!(reader.calls.len(), if edition == 5 { 3 } else { 4 });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.closed, 1);
    }
}
#[tokio::test]
async fn unsupported_platforms_and_missing_native_authority_stop_before_pressure_or_history() {
    for edition in [2, 3, 4, 5, 8] {
        let identity = replace(
            &authority(edition),
            &[(if edition == 5 { "updateability" } else { "recovery_fork_guid" }, Val::Null)],
        );
        let mut reader = FakeRead::new(initial(edition, identity));
        let error = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
        assert_eq!(reader.calls.len(), if edition == 5 { 2 } else { 3 });
        assert!(reader.calls.iter().all(|call| !call.sql.contains("sys.database_query_store_options")));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    for edition in [6, 9, 11] {
        let mut reader = FakeRead::new(initial(edition, authority(edition)));
        let error = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(reader.calls.len(), 1, "unsupported platform never reaches instance/database authority");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = initial(3, replace(&authority(3), &[("major", Val::Int(17))]));
    let Ok(metadata) = &mut rows[0] else { panic!() };
    metadata[0] = replace(&metadata[0], &[("major", Val::Text("17".into()))]);
    let mut reader = FakeRead::new(rows);
    assert_eq!(
        DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.err().unwrap().code,
        ErrorCode::Unsupported
    );
    assert_eq!(reader.calls.len(), 3, "a known future server is not this accepted SQL2022 compatibility profile");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// The history belongs to the database, so its primary needs no more than the database's own ID and one connection. A copy
/// has the same ID, so it has to say which one it is, but not since when it runs.
#[tokio::test]
async fn an_azure_database_whose_server_hides_itself_is_known_while_the_connection_lasts() {
    let hidden = |changes: &[(&'static str, Val)]| replace(&replace(&authority(5), &epoch_fields(false)), changes);
    let read_again = async |before: NativeRow, after: NativeRow| {
        let mut rows = initial(5, before);
        rows.push(Ok(vec![after]));
        let mut reader = FakeRead::new(rows);
        let original = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await?;
        let last = original.recheck(&mut reader, "fixture.invalid", 1433).await?;
        original.completed(&last)
    };
    for nameless in [&[][..], &[("replica_id", Val::Null)]] {
        let completed = read_again(hidden(nameless), hidden(nameless)).await.unwrap();
        assert!(completed.names_only_its_database() && completed.names_its_database());
        assert_eq!(completed.database_writable, Some(true));
    }
    let of_another = [("physical_incarnation", Val::Text("30000000-0000-0000-0000-000000000003".into()))];
    for (before, after) in [
        (hidden(&[]), authority(5)),
        (authority(5), hidden(&[])),
        (hidden(&[]), hidden(&[("replica_id", Val::Null)])),
        (hidden(&[]), hidden(&of_another)),
    ] {
        let changed = read_again(before, after).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&changed), CollectionStop::SourceChanged);
    }

    let read_only = ("updateability", Val::Text("READ_ONLY".into()));
    let copy = hidden(std::slice::from_ref(&read_only));
    let completed = read_again(copy.clone(), copy.clone()).await.unwrap();
    assert!(completed.names_its_database() && !completed.names_only_its_database());
    assert_eq!(completed.partition.hidden_part(), Some(MissingIdentity::Epoch));
    assert_eq!(completed.database_writable, Some(false));
    let another = replace(&copy, &[("replica_id", Val::Text("11111111-2222-3333-4444-555555555555".into()))]);
    let changed = read_again(copy, another).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&changed), CollectionStop::SourceChanged);

    let nameless = [read_only, ("replica_id", Val::Null), ("database_edition", Val::Text("Hyperscale".into()))];
    for row in [hidden(&nameless), replace(&authority(5), &nameless)] {
        let refused = DatabaseAcquisition::read(&mut FakeRead::new(initial(5, row)), "fixture.invalid", 1433).await;
        let refusal = refused.err().unwrap().diagnostic().unwrap().refusal.clone();
        assert!(
            matches!(&refusal, Some(SourceRefusal::HiddenServer { answer }) if answer.missing == "ReplicaID"),
            "{refusal:?}"
        );
    }
}

#[tokio::test]
async fn final_native_recovery_process_or_updateability_change_cannot_complete_an_owner() {
    for edition in [3, 8] {
        for changes in [
            vec![("recovery_fork_guid", Val::Text("other-native-fork".into()))],
            vec![("database_file_guid", Val::Null)],
            vec![("updateability", Val::Text("READ_ONLY".into()))],
        ] {
            let mut rows = initial(edition, authority(edition));
            rows.extend(initial(edition, replace(&authority(edition), &changes)));
            let mut reader = FakeRead::new(rows);
            let original = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
            assert!(original.recheck(&mut reader, "fixture.invalid", 1433).await.is_err());
            assert_eq!(reader.calls.len(), 6);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
        let mut rows = initial(edition, authority(edition));
        let mut after = initial(edition, authority(edition));
        after[1] = Ok(vec![crate::instance::fixture::epoch(101)]);
        rows.extend(after);
        let mut reader = FakeRead::new(rows);
        let original = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        assert_eq!(
            CollectionStop::from_error(&original.recheck(&mut reader, "fixture.invalid", 1433).await.err().unwrap()),
            CollectionStop::SourceChanged
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
struct FencedRead {
    inner: FakeRead,
    generation: Arc<AtomicU64>,
}
#[async_trait::async_trait]
impl SqlServerSession for FencedRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        self.inner.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        Some(self.generation.load(Ordering::SeqCst))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

#[tokio::test]
async fn fencing_and_native_lifecycle_stops_do_not_reenter_with_a_replacement_reader() {
    for edition in [3, 8] {
        let generation = Arc::new(AtomicU64::new(1));
        let mut reader =
            FencedRead { inner: FakeRead::new(initial(edition, authority(edition))), generation: generation.clone() };
        let original = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        generation.store(2, Ordering::SeqCst);
        assert_eq!(
            CollectionStop::from_error(&original.admit(&mut reader).await.err().unwrap()),
            CollectionStop::SourceChanged
        );
        assert_eq!(reader.inner.calls.len(), 3, "fence is checked before another native dispatch");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.inner.closed, 1);
        for stop in [CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed, CollectionStop::QueryLimit] {
            let mut rows = initial(edition, authority(edition));
            rows.push(Err(ReadError::Stopped(stop)));
            let mut reader = FakeRead::new(rows);
            reader.shutdown = SourceShutdown::Unconfirmed;
            let original = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
            assert_eq!(CollectionStop::from_error(&original.admit(&mut reader).await.err().unwrap()), stop);
            assert_eq!(reader.calls.len(), 4);
            assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
        }
    }
}

#[tokio::test]
async fn a_valid_final_native_clock_regression_is_source_changed_before_header_completion() {
    for edition in [3, 8] {
        let mut replies = initial(edition, authority(edition));
        let mut final_rows = initial(
            edition,
            replace(&authority(edition), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]),
        );
        let Ok(platform) = &mut final_rows[0] else { panic!() };
        platform[0] = replace(&platform[0], &[("observed_at", Val::Text("2020-01-01T05:59:58Z".into()))]);
        replies.extend(final_rows);
        let mut reader = FakeRead::new(replies);
        let original = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        let final_owner = original.recheck(&mut reader, "fixture.invalid", 1433).await.unwrap();
        assert!(original.owner().unwrap().is_valid());
        assert!(final_owner.owner().unwrap().is_valid(), "each native observation is well formed within its own read");
        assert_eq!(
            CollectionStop::from_error(&original.completed(&final_owner).err().unwrap()),
            CollectionStop::SourceChanged
        );
        assert_eq!(reader.calls.len(), 6, "chronology comparison performs no repair read");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn managed_profile_does_not_borrow_a_boxed_major_and_uses_the_existing_instance_admission() {
    let mut rows = initial(8, replace(&authority(8), &[("major", Val::Int(12))]));
    let Ok(platform) = &mut rows[0] else { panic!() };
    platform[0] = replace(&platform[0], &[("major", Val::Text("12".into()))]);
    rows.push(Ok(vec![instance_pressure_row()]));
    let mut reader = FakeRead::new(rows);
    let acquisition = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    assert_eq!(acquisition.edition(), 8);
    assert!(acquisition.target().database().unwrap().incarnation.is_none());
    acquisition.admit(&mut reader).await.unwrap();
    assert_eq!(reader.calls.len(), 4);
    assert!(reader.calls[3].sql.contains("sys.dm_os_schedulers"));
    assert!(!reader.calls[3].sql.contains("sys.dm_db_resource_stats"));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_catalog_is_read_only_on_the_server_and_the_connection_that_were_checked() {
    let server = || FakeRead::new(initial(3, authority(3)));
    for (mut reader, edition, stop) in [
        (server(), 3, None),
        (server(), 2, Some(CollectionStop::SourceChanged)),
        (server().change_generation_at(2), 3, Some(CollectionStop::SourceChanged)),
        (server().without_generation(), 3, Some(CollectionStop::SourceUnavailable)),
        (server().with_generation(0), 3, Some(CollectionStop::SourceUnavailable)),
    ] {
        let read = DatabaseAcquisition::read_catalog(&mut reader, "fixture.invalid", 1433, edition).await;
        assert_eq!(read.err().map(|error| CollectionStop::from_error(&error)), stop);
    }
}

/// Measured on SQL Server 2022: a restart, a rename, a detach and attach keep both. A restore over the database changes
/// the fork. A copy and a new database change both.
#[tokio::test]
async fn a_restore_begins_other_query_ids_and_a_restart_doesnt() {
    async fn of(edition: i64, start: i64, changes: &[(&str, Val)]) -> QueryIdGeneration {
        let mut rows = initial(edition, replace(&authority(edition), changes));
        if edition != 5 {
            rows[1] = Ok(vec![crate::instance::fixture::epoch(start)]);
        }
        let mut reader = FakeRead::new(rows);
        let acquisition = DatabaseAcquisition::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        acquisition.query_id_generation().unwrap()
    }
    assert_eq!(of(5, 100, &[]).await, QueryIdGeneration::InTarget);
    let other = || Val::Text("other".into());
    for edition in [2, 3, 4, 8] {
        let before = of(edition, 100, &[]).await;
        assert!(matches!(before, QueryIdGeneration::Known { .. }));
        assert_eq!(before, of(edition, 101, &[]).await, "a restart of the server");
        let restored = of(edition, 100, &[("recovery_fork_guid", other())]).await;
        let copied = of(edition, 100, &[("recovery_fork_guid", other()), ("database_guid", other())]).await;
        assert!(before != restored && before != copied && restored != copied);
    }
}
