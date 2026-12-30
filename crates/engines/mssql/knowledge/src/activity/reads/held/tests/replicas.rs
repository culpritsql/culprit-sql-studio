use crate::activity::MssqlActivityPoint;
use crate::activity::reads::IdentityDetail;
use crate::activity::reads::held::ActivityReader;
use crate::activity::reads::held::fixture::{FakeRead, authority, metadata, reader, replace};
use crate::row::{NativeRow, Val};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{SourceState, UnplacedAnswer};
use culprit_protocol::activity::ActivityFrame as NativeActivityFrame;
use culprit_protocol::{CollectionStop, SourceShutdown};

pub(super) const OTHER_REPLICA: &str = "91487244-730d-4b83-8e49-d482241c7289";

fn replies(row: NativeRow) -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![Ok(vec![authority(&row)]), Ok(vec![row.clone()]), Ok(vec![authority(&row)])]
}

async fn captured(row: NativeRow) -> NativeActivityFrame<MssqlActivityPoint> {
    let mut owner = reader(replies(row), IdentityDetail::AzureDatabase);
    let frame = crate::activity::reads::held::census::capture(&mut owner, None).await.unwrap();
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    frame
}

#[tokio::test]
async fn native_members_partition_one_logical_database_while_observed_roles_do_not_become_member_keys() {
    let primary = captured(metadata(42)).await;
    let secondary = captured(replace(&metadata(42), &[("updateability", Val::Text("READ_ONLY".into()))])).await;
    assert_eq!(primary.context.target, secondary.context.target);
    assert_eq!(
        primary.context.partition, secondary.context.partition,
        "role is observed state, not a member ID or epoch"
    );
    assert_eq!(secondary.snapshot.database_writable, Some(false));
    let other = captured(replace(&metadata(42), &[("replica_id", Val::Text(OTHER_REPLICA.into()))])).await;
    assert_eq!(primary.context.target, other.context.target);
    assert!(!primary.context.partition.same_member(&other.context.partition));
    assert_ne!(primary.snapshot.epoch, other.snapshot.epoch);
}

#[tokio::test]
async fn native_process_restart_changes_the_scope_epoch_without_inventing_a_new_compute_member() {
    let mut first = reader(replies(metadata(42)), IdentityDetail::AzureDatabase);
    let before = crate::activity::reads::held::census::capture(&mut first, None).await.unwrap();
    let mut restarted = replies(metadata(42));
    for index in [0, 2] {
        let rows = restarted[index].as_mut().unwrap();
        rows[0] = replace(&rows[0], &[("local_started_ticks", Val::Int(200))]);
    }
    let mut restarted = reader(restarted, IdentityDetail::AzureDatabase);
    let after = crate::activity::reads::held::census::capture(&mut restarted, None).await.unwrap();
    assert!(before.context.partition.same_member(&after.context.partition));
    assert_ne!(before.context.partition, after.context.partition);
    assert_ne!(before.snapshot.epoch, after.snapshot.epoch);
}

/// After a failover another copy takes the writes. Its first poll then shows that nothing goes on in the one before.
#[tokio::test]
async fn only_the_writable_copy_of_a_hyperscale_database_says_that_no_other_one_takes_writes() {
    let says = async |fields: &[(&str, Val)]| {
        let frame = captured(replace(&metadata(42), fields)).await;
        (frame.snapshot.coverage.only_writer, frame.snapshot.server_started_at().is_some())
    };
    let other = ("replica_id", Val::Text(OTHER_REPLICA.into()));
    assert_eq!(says(&[]).await, (true, true));
    assert_eq!(says(std::slice::from_ref(&other)).await, (true, true));
    assert_eq!(says(&[other, ("updateability", Val::Text("READ_ONLY".into()))]).await, (false, true));
    let general = [("replica_id", Val::Null), ("database_edition", Val::Text("GeneralPurpose".into()))];
    assert_eq!(says(&general).await, (false, true), "there the writable copy keeps its name");
    assert!(!says(&[("updateability", Val::Null)]).await.0);
}

/// Without a replica the server takes the connection to the primary and raises no error.
#[tokio::test]
async fn a_poll_that_asked_for_a_replica_says_when_it_got_the_primary() {
    let says = async |asks: bool, role: &str| {
        let row = replace(&metadata(42), &[("updateability", Val::Text(role.into()))]);
        let mut owner = reader(replies(row), IdentityDetail::AzureDatabase).asking_for_a_replica(asks);
        let frame = crate::activity::reads::held::census::capture(&mut owner, None).await.unwrap();
        assert_eq!(frame.snapshot.coverage.state, SourceState::Collected, "its rows are whole");
        frame.snapshot.coverage.missing_rows_message().map(|said| said.render())
    };
    assert_eq!(says(true, "READ_WRITE").await, Some(culprit_model::t!("collection.not_a_replica")));
    assert_eq!(says(true, "READ_ONLY").await, None);
    assert_eq!(says(false, "READ_WRITE").await, None);
}

/// The rows of the tiers without a replica ID follow Microsoft's documentation. None was recorded there.
#[tokio::test]
async fn a_poll_follows_a_database_without_replica_ids_and_says_why_it_cannot_follow_another() {
    let tier = |name: &str| {
        let tier = [("replica_id", Val::Null), ("database_edition", Val::Text(name.into()))];
        replace(&metadata(42), &tier)
    };
    let general = captured(tier("GeneralPurpose")).await;
    assert!(general.context.partition.is_qualified());
    assert_eq!((general.snapshot.coverage.state, general.snapshot.coverage.unplaced), (SourceState::Collected, None));

    let answer = |product| Some(UnplacedAnswer::new("ReplicaID", product));
    for (row, expected) in [
        (tier("Hyperscale"), answer(Some("Hyperscale"))),
        (tier("Another Tier"), answer(Some("Another Tier"))),
        (replace(&tier("Hyperscale"), &[("database_edition", Val::Null)]), answer(None)),
    ] {
        let frame = captured(row).await;
        assert!(frame.context.partition.continuity_gap().is_some());
        assert_eq!((frame.snapshot.coverage.state, frame.snapshot.coverage.unplaced), (SourceState::Partial, expected));
        assert_eq!(frame.rows.len(), 1);
    }

    // This session doesn't say which connection it is. With that, the poll can follow the sessions, see `hidden_start`.
    for (database_wide, right) in [(1, "##MS_ServerStateReader##"), (0, "VIEW DATABASE STATE")] {
        let mut native = replies(replace(&tier("Standard"), &[("database_wide", Val::Int(database_wide))]));
        for index in [0, 2] {
            let rows = native[index].as_mut().unwrap();
            rows[0] = replace(&rows[0], &crate::activity::reads::held::database_context::fixture::epoch_fields(false));
        }
        let mut owner = reader(native, IdentityDetail::AzureDatabase);
        let frame = crate::activity::reads::held::census::capture(&mut owner, None).await.unwrap();
        let expected = UnplacedAnswer::new("sqlserver_start_time", Some("Standard")).needs(right);
        assert_eq!(frame.snapshot.coverage.unplaced, Some(expected));
    }
}

#[tokio::test]
async fn missing_member_native_epoch_or_role_preserves_positive_rows_without_current_head_or_focus_authority() {
    for missing in ["member", "process", "role"] {
        let row = match missing {
            "member" => replace(&metadata(42), &[("replica_id", Val::Null)]),
            "role" => replace(&metadata(42), &[("updateability", Val::Null)]),
            _ => metadata(42),
        };
        let mut native = replies(row);
        if missing == "process" {
            for index in [0, 2] {
                let rows = native[index].as_mut().unwrap();
                rows[0] =
                    replace(&rows[0], &crate::activity::reads::held::database_context::fixture::epoch_fields(false));
            }
        }
        let mut owner = reader(native, IdentityDetail::AzureDatabase);
        let frame = crate::activity::reads::held::census::capture(&mut owner, None).await.unwrap();
        assert_eq!(frame.rows.len(), 1);
        assert!(!frame.context.partition.is_qualified(), "{missing}");
        assert_eq!(frame.snapshot.coverage.state, SourceState::Partial);
        assert!(!frame.snapshot.coverage.complete_scope);
        assert_eq!(frame.snapshot.coverage.stopped, Some(CollectionStop::SourceUnavailable));
        assert!(frame.snapshot.epoch.is_none());
        assert_eq!(owner.query_count(), 4);
        assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn member_role_and_native_process_changes_during_one_reader_stop_publication() {
    for (field, value) in [
        ("replica_id", Val::Text(OTHER_REPLICA.into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("local_process_id", Val::Int(12)),
        ("local_started_ticks", Val::Int(200)),
        ("local_started_without_offset", Val::Text("2020-01-01T05:00:00".into())),
    ] {
        let mut native = replies(metadata(42));
        let rows = native[2].as_mut().unwrap();
        rows[0] = replace(&rows[0], &[(field, value)]);
        let mut owner = reader(native, IdentityDetail::AzureDatabase);
        let error = crate::activity::reads::held::census::capture(&mut owner, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(owner.query_count(), 4);
        assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    }
}

pub(super) struct Reconnecting {
    pub inner: FakeRead,
    pub after: usize,
}
#[async_trait::async_trait]
impl SqlServerSession for Reconnecting {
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
        Some(if self.inner.calls.len() >= self.after { 2 } else { 1 })
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

#[tokio::test]
async fn reconnecting_to_the_same_native_member_and_process_cannot_reuse_an_earlier_reader_authority() {
    let base = reader(replies(metadata(42)), IdentityDetail::AzureDatabase);
    let (inner, options) = base.fixture_parts();
    let mut owner = ActivityReader::new(Reconnecting { inner, after: 3 }, options, "fixture.invalid".into(), 1433);
    let error = crate::activity::reads::held::census::capture(&mut owner, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(owner.query_count(), 4);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn reconnecting_during_boxed_authority_acquisition_stops_before_projection_or_baseline_work() {
    let platform = crate::instance::fixture::metadata();
    let other_platform = replace(
        &platform,
        &[
            ("server_name", Val::Text("another-native-instance".into())),
            ("machine_name", Val::Text("another-native-machine".into())),
        ],
    );
    let local = replace(&metadata(42), &[("edition", Val::Int(3)), ("major", Val::Int(16))]);
    let native = vec![
        Ok(vec![platform]),
        Ok(vec![crate::instance::fixture::epoch(100)]),
        Ok(vec![crate::activity::reads::held::database_context::fixture::row(3)]),
        Ok(vec![local]),
        Ok(vec![other_platform]),
        Ok(vec![crate::instance::fixture::epoch(100)]),
        Ok(vec![crate::activity::reads::held::database_context::fixture::row(3)]),
    ];
    let base = reader(native, IdentityDetail::Endpoint);
    let (inner, options) = base.fixture_parts();
    let mut owner = ActivityReader::new(Reconnecting { inner, after: 2 }, options, "fixture.invalid".into(), 1433);
    let error = crate::activity::reads::held::census::capture(&mut owner, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(owner.query_count(), 2, "ownership loss cannot start database projection or replacement baseline work");
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    assert_eq!(owner.session().inner.closed, 1);
}

#[tokio::test]
async fn terminal_authority_and_replica_baseline_cancellation_preserve_source_fencing_and_forbid_replacement_work() {
    for stage in [0, 1, 2] {
        let mut native = replies(metadata(42));
        native[stage] = Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        let mut owner = reader(native, IdentityDetail::AzureDatabase);
        owner.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
        let error = crate::activity::reads::held::census::capture(&mut owner, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        // Two queries read the sessions, and one reply answers both.
        assert_eq!(owner.query_count(), stage as u32 + 1 + u32::from(stage == 2));
        assert_eq!(owner.close().await, SourceShutdown::Unconfirmed);
        assert_eq!(owner.session().closed, 1);
    }
}
