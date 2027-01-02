use super::fixture::azure_platform;
use super::*;
use crate::activity::reads::held::database_context::fixture::{epoch_fields, row};
use crate::instance::fixture::{epoch, metadata};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{StateSourceCoverage, error::SourceRefusal};
use culprit_protocol::{CollectionStop, LocalResourceReadScope, SourcePartition, SourceShutdown, source_read::SameAs};

#[tokio::test]
async fn shared_owner_uses_the_callers_reader_and_keeps_source_scope_separate_from_execution_history() {
    let mut reader = FakeRead::new(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![row(3)]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![row(3)]),
    ]);
    let before = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    let after = before.recheck(&mut reader, "fixture.invalid", 1433).await.unwrap();
    let context = before.completed(&after).unwrap();
    assert!(context.partition.is_qualified());
    assert!(matches!(context.partition, SourcePartition::InstanceLocal { .. }));
    assert_eq!(context.database_writable, Some(true));
    assert_eq!(reader.queries(), 6);
    assert_eq!(reader.closed, 0, "source-context helpers never close or replace their caller's owner");
    assert!(
        reader
            .calls
            .iter()
            .all(|call| !call.sql.contains("sys.dm_exec_requests")
                && !call.sql.contains("sys.query_store_runtime_stats"))
    );
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn equal_missing_member_facts_preserve_an_unqualified_raw_point_without_inventing_an_epoch() {
    let unknown = replace(&row(5), &[("replica_id", Val::Null)]);
    let mut reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![unknown.clone()]), Ok(vec![unknown])]);
    let before = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    let after = before.recheck(&mut reader, "fixture.invalid", 1433).await.unwrap();
    assert!(!before.is_qualified());
    assert!(!before.same_source(&after));
    let context = before.completed(&after).unwrap();
    assert!(!context.partition.is_qualified());
    assert!(matches!(context.partition, SourcePartition::InstanceLocal { member: None, epoch: None }));
    assert_eq!(reader.queries(), 3);
}

#[tokio::test]
async fn observed_member_role_process_and_database_changes_reject_completed_ownership() {
    for (field, value) in [
        ("replica_id", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("local_process_id", Val::Int(12)),
        ("selected_database_id", Val::Int(8)),
    ] {
        let mut reader = FakeRead::new(vec![
            Ok(vec![azure_platform()]),
            Ok(vec![row(5)]),
            Ok(vec![replace(&row(5), &[(field, value)])]),
        ]);
        let before = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        let after = before.recheck(&mut reader, "fixture.invalid", 1433).await.unwrap();
        let error = before.completed(&after).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(reader.queries(), 3);
    }
}

#[tokio::test]
async fn terminal_native_rechecks_propagate_without_replaying_or_closing_the_owner() {
    for stop in [CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed, CollectionStop::QueryLimit] {
        let mut reader =
            FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![row(5)]), Err(ReadError::Stopped(stop))]);
        let before = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        let error = before.recheck(&mut reader, "fixture.invalid", 1433).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.queries(), 3);
        assert_eq!(reader.closed, 0);
    }
}

#[test]
fn authority_templates_do_not_acquire_activity_column_metadata() {
    for identity in [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase] {
        let authority = query(identity, Detail::Authority);
        assert_eq!(authority.matches(crate::database_identity::catalog::BINDING).count(), 1);
        assert!(authority.contains("@culprit_catalog_current_id AS selected_database_id"));
        assert!(authority.contains("sd.database_id AS catalog_database_id,sd.name AS catalog_database_name"));
        assert!(!authority.contains("WHERE sd.database_id=DB_ID()"));
        assert!(!authority.contains("sys.all_columns"));
        assert!(!authority.contains("request_page_server_read_capability"));
        for detail in [Detail::Activity, Detail::PageLookup] {
            let requested = query(identity, detail);
            assert!(requested.contains(crate::activity::reads::held::page_server_reads::CAPABILITY));
            assert!(requested.contains(" AS request_page_server_read_capability,"));
            assert!(!requested.contains("r.page_server_reads"), "authority selects no request counters");
        }
    }
}

/// One statement that joins `sys.databases` with the other views takes a busy server twice as long to compile, and every read
/// asks this first. Both steps have the same hints, so neither needs a page of tempdb that the whole has to do without.
#[test]
fn the_question_about_a_database_reads_its_row_in_a_step_of_its_own() {
    use crate::activity::reads::sql::{LOOP_JOINS_ONLY, NO_SPOOLS};
    for identity in [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase] {
        for (detail, hints) in [
            (Detail::Authority, LOOP_JOINS_ONLY),
            (Detail::Activity, LOOP_JOINS_ONLY),
            (Detail::PageLookup, NO_SPOOLS),
            (Detail::TaskSpace, NO_SPOOLS),
        ] {
            let asked = query(identity, detail);
            let (row, rest) = asked.split_once(&format!(" {hints};\n")).unwrap();
            let (_, row) = row.rsplit_once("SELECT /* culprit */ ").unwrap();
            assert!(row.ends_with("FROM sys.databases WHERE name=@culprit_catalog_current_name"), "{row}");
            assert!(rest.starts_with("SELECT TOP (@P1) /* culprit */") && rest.ends_with(hints), "{rest}");
            assert!(!rest.contains("sys.databases"), "{rest}");
            assert!(rest.contains("WHERE @culprit_catalog_row_id IS NOT NULL) sd"), "a hidden row stays no row");
        }
    }
}

#[tokio::test]
async fn optional_activity_detail_uses_the_same_context_owner_and_dispatch_count() {
    use crate::activity::reads::held::page_server_reads::Availability;
    for detail in [Detail::Authority, Detail::Activity, Detail::PageLookup] {
        let original = row(5);
        let mut fields = original.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
        let requested = !matches!(detail, Detail::Authority);
        if requested {
            fields.push(("request_page_server_read_capability", Val::Int(1)));
        }
        let native = NativeRow::of(&fields);
        let mut reader = FakeRead::new(vec![Ok(vec![native.clone()]), Ok(vec![native])]);
        let (before, _) =
            read_initial(&mut reader, "fixture.invalid", 1433, IdentityDetail::AzureDatabase, detail).await.unwrap();
        let (after, _) = read_again(&mut reader, "fixture.invalid", 1433, &before, detail).await.unwrap();
        let expected = if requested { Availability::Available } else { Availability::Unknown };
        assert_eq!(before.activity.request_page_server_read_capability, expected);
        assert_eq!(after.activity.request_page_server_read_capability, expected);
        assert!(before.same_source(&after));
        assert!(before.completed(&after).unwrap().partition.is_qualified());
        assert_eq!(reader.queries(), 2);
        assert_eq!(reader.closed, 0);
        for call in &reader.calls {
            assert_eq!(call.limit, 1);
            assert!(matches!(&call.parameters[..], [SqlParameter::Integer(1)]));
            assert_eq!(call.sql.contains("request_page_server_read_capability"), requested);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.closed, 1);
    }
}

#[tokio::test]
async fn azure_current_and_catalog_ids_remain_distinct_through_the_same_owned_recheck() {
    let native = replace(&row(5), &[("catalog_database_id", Val::Int(90_001))]);
    let mut reader = FakeRead::new(vec![Ok(vec![native.clone()]), Ok(vec![native])]);
    let (before, _) =
        read_initial(&mut reader, "fixture.invalid", 1433, IdentityDetail::AzureDatabase, Detail::Authority)
            .await
            .unwrap();
    let (after, _) = read_again(&mut reader, "fixture.invalid", 1433, &before, Detail::Authority).await.unwrap();
    assert_eq!(before.database_id, 7, "only the original current ID can select native DMV rows");
    assert_eq!(before.catalog_database_id, 90_001, "the Azure catalog ID is an independent namespace");
    assert!(before.completed(&after).unwrap().partition.is_qualified());
    assert_eq!(reader.queries(), 2);
    assert_eq!(reader.closed, 0);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// The views say for how many milliseconds the process has run, on Azure and on a server of one's own.
#[tokio::test]
async fn a_process_started_as_long_before_the_read_as_it_has_run() {
    let started = |context: &Context| context.server_started_at().map(|at| at.as_str().to_owned());
    let instant = |text: &str| UtcInstant::parse(text).ok().map(|at| at.as_str().to_owned());
    let mut boxed = FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![row(3)])]);
    let owner = Context::read(&mut boxed, "fixture.invalid", 1433).await.unwrap();
    assert_eq!(started(&owner), instant("2020-01-01T05:59:59.600Z"));
    let azure = |row: NativeRow| async move {
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        let detail = IdentityDetail::AzureDatabase;
        read_initial(&mut reader, "fixture.invalid", 1433, detail, Detail::Authority).await.unwrap().0
    };
    let first = azure(row(5)).await;
    assert_eq!(started(&first), instant("2020-01-01T05:59:59.100Z"));
    let later = azure(replace(&row(5), &[("local_now_ticks", Val::Int(2_000))])).await;
    assert!(first.same_observed_source(&later), "for how long it has run is no part of who it is");
    let hidden = ["local_process_id", "local_started_ticks", "local_now_ticks", "local_started_without_offset"];
    let unknown = azure(replace(&row(5), &hidden.map(|name| (name, Val::Null)))).await;
    assert_eq!(started(&unknown), None);
}

#[tokio::test]
async fn changed_catalog_id_is_not_repaired_from_an_equal_current_id_or_display_name() {
    let initial = replace(&row(5), &[("catalog_database_id", Val::Int(90_001))]);
    let final_row = replace(&initial, &[("catalog_database_id", Val::Int(90_002))]);
    let mut reader = FakeRead::new(vec![Ok(vec![initial]), Ok(vec![final_row])]);
    let (before, _) =
        read_initial(&mut reader, "fixture.invalid", 1433, IdentityDetail::AzureDatabase, Detail::Authority)
            .await
            .unwrap();
    let (after, _) = read_again(&mut reader, "fixture.invalid", 1433, &before, Detail::Authority).await.unwrap();
    assert_eq!(before.database_id, after.database_id);
    assert_eq!(before.activity.database, after.activity.database);
    assert_eq!(CollectionStop::from_error(&before.completed(&after).unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(reader.queries(), 2);
    assert_eq!(reader.closed, 0);
}

#[tokio::test]
async fn missing_invalid_or_foreign_catalog_rows_cannot_supply_authority() {
    let missing_id = NativeRow::of(
        &row(5)
            .columns()
            .filter(|(name, _)| *name != "catalog_database_id")
            .map(|(name, value)| (name, value.clone()))
            .collect::<Vec<_>>(),
    );
    for (case, native) in [
        ("missing-id", missing_id),
        ("null-id", replace(&row(5), &[("catalog_database_id", Val::Null)])),
        ("zero-id", replace(&row(5), &[("catalog_database_id", Val::Int(0))])),
        ("negative-id", replace(&row(5), &[("catalog_database_id", Val::Int(-1))])),
        ("foreign-name", replace(&row(5), &[("catalog_database_name", Val::Text("other".into()))])),
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![native])]);
        assert!(
            read_initial(&mut reader, "fixture.invalid", 1433, IdentityDetail::AzureDatabase, Detail::Authority)
                .await
                .is_err(),
            "{case}"
        );
        assert_eq!(reader.queries(), 1, "{case}");
        assert_eq!(reader.closed, 0, "{case}: the caller retains its existing owner");
    }
    let native = replace(&row(3), &[("catalog_database_id", Val::Int(90_001))]);
    let mut reader = FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![native])]);
    let error = Context::read(&mut reader, "fixture.invalid", 1433).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(reader.queries(), 3, "boxed/MI namespaces must still agree");
    assert_eq!(reader.closed, 0);
}

#[tokio::test]
async fn boxed_local_comparison_uses_the_original_recovery_and_process_epoch_without_a_global_incarnation() {
    let mut first = FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![row(3)])]);
    let owner = Context::read(&mut first, "fixture.invalid", 1433).await.unwrap();
    let original = owner.completed(&owner).unwrap();
    assert!(original.target.database().unwrap().incarnation.is_none());
    assert!(original.same_local_database_owner(&original));
    assert!(LocalResourceReadScope::from_context(&original).is_ok());
    assert!(!SourcePartition::Target.identifies_database(&original.target));
    assert_eq!(first.queries(), 3);
    assert_eq!(first.close().await, SourceShutdown::Quiescent);
    for changed in ["database_guid", "recovery_fork_guid", "database_file_guid", "process", "member", "unknown"] {
        let mut platform = metadata();
        let mut process = epoch(100);
        let mut database = row(3);
        match changed {
            "process" => process = epoch(200),
            "member" => {
                platform = replace(&platform, &[("machine_name", Val::Text("different-native-machine".into()))])
            }
            "unknown" => database = replace(&database, &[("database_guid", Val::Null)]),
            field => database = replace(&database, &[(field, Val::Text(format!("different-{field}")))]),
        }
        let mut reader = FakeRead::new(vec![Ok(vec![platform]), Ok(vec![process]), Ok(vec![database])]);
        let changed_owner = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        let point = changed_owner.completed(&changed_owner).unwrap();
        assert!(!original.same_local_database_owner(&point), "{changed}");
        assert_eq!(reader.queries(), 3);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// Rows that a database keeps, or that one connection reads at once, need no proof that lasts until the next read.
#[tokio::test]
async fn a_read_of_one_database_asks_only_for_the_proof_that_it_needs() {
    let says = |changes: &[(&'static str, Val)]| replace(&row(5), changes);
    let hides_its_start = |changes: &[(&'static str, Val)]| replace(&says(&epoch_fields(false)), changes);
    let read_only = || ("updateability", Val::Text("READ_ONLY".into()));
    let of_tier = |tier: &str| ("database_edition", Val::Text(tier.into()));
    let nameless = || ("replica_id", Val::Null);
    let place = async |row: NativeRow| {
        let mut reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![row])]);
        let context = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        context.require_database().map(|()| context.database_read(&context.activity.at).unwrap())
    };

    // What the server says is saved, if it is enough by itself.
    for row in [says(&[]), says(&[read_only()]), says(&[read_only(), nameless(), of_tier("GeneralPurpose")])] {
        assert!(place(row).await.unwrap().has_qualified_local_owner());
    }
    // There is only one primary.
    for row in [hides_its_start(&[]), hides_its_start(&[nameless(), of_tier("Hyperscale")]), says(&[nameless()])] {
        let read = place(row).await.unwrap();
        assert_eq!((read.partition, read.database_writable), (SourcePartition::Target, Some(true)));
    }
    // A copy says which one it is, or that it is a copy where no tier names them.
    for row in [hides_its_start(&[read_only()]), hides_its_start(&[read_only(), nameless(), of_tier("Premium")])] {
        let read = place(row).await.unwrap();
        assert!(matches!(&read.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: None }), "{read:?}");
        assert_eq!(read.database_writable, Some(false));
    }
    for row in [says(&[read_only(), nameless()]), hides_its_start(&[read_only(), nameless(), of_tier("Hyperscale")])] {
        let refusal = place(row).await.unwrap_err().diagnostic().unwrap().refusal.clone();
        assert!(matches!(&refusal, Some(SourceRefusal::HiddenServer { answer }) if answer.missing == "ReplicaID"));
    }
    assert!(place(says(&[("updateability", Val::Null)])).await.is_err(), "nobody knows whether it is the primary");
}

/// A question that knows when its server was started gets no answer from one that hides it now. The refusal names what would
/// show it. A question that never knew the start can miss nothing of that, so there it's another server.
#[tokio::test]
async fn only_a_question_that_knows_the_start_of_its_server_asks_for_the_right_to_see_it() {
    let answered = async |start: bool, role: &str| {
        let says = replace(&row(5), &epoch_fields(start));
        let says = replace(&says, &[("updateability", Val::Text(role.into()))]);
        let mut reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![says])]);
        Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap()
    };
    let asked_at = |place: &Context| {
        LocalResourceReadScope::for_question(SameAs::Request, &place.completed(place).unwrap()).unwrap()
    };
    let (shown, hidden) = (answered(true, "READ_WRITE").await, answered(false, "READ_WRITE").await);
    assert!(shown.require_place(&asked_at(&shown)).is_ok() && hidden.require_place(&asked_at(&hidden)).is_ok());
    let refusal = |here: &Context, asked: &Context| {
        here.require_place(&asked_at(asked)).unwrap_err().diagnostic().and_then(|said| said.refusal.clone())
    };
    let refused = refusal(&hidden, &shown);
    let Some(SourceRefusal::MissingRight { rights, .. }) = refused else { panic!("{refused:?}") };
    assert_eq!(rights, ["##MS_ServerStateReader##"]);
    let after_a_failover = answered(false, "READ_ONLY").await;
    assert_eq!(refusal(&after_a_failover, &hidden), None);
}

/// The samples of a copy are kept beside those of the primary, so somebody has to be able to say whose they are.
#[tokio::test]
async fn the_history_of_a_copy_names_whoever_reads_it_as_exactly_as_the_server_does() {
    let place = async |start: bool, tier: &str, replica: Val| {
        let says = replace(&row(5), &epoch_fields(start));
        let copy = [
            ("updateability", Val::Text("READ_ONLY".into())),
            ("database_edition", Val::Text(tier.into())),
            ("replica_id", replica),
        ];
        let mut reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![replace(&says, &copy)])]);
        let context = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        context.readable_resource_history_reader().map(|read| read.partition)
    };
    let id = || Val::Text("91487244-730d-4b83-8e49-d482241c7288".into());
    let said = |partition: SourcePartition| {
        let SourcePartition::InstanceLocal { member, epoch } = partition else { panic!("{partition:?}") };
        (member.is_some(), epoch.is_some())
    };
    assert_eq!(said(place(true, "Hyperscale", id()).await.unwrap()), (true, true), "its samples name the same copy");
    assert_eq!(said(place(true, "Premium", Val::Null).await.unwrap()), (false, true), "its samples name no copy");
    assert_eq!(said(place(false, "Premium", Val::Null).await.unwrap()), (true, false), "nothing else says who reads");
    let refused = place(false, "Hyperscale", Val::Null).await.unwrap_err();
    let refusal = refused.diagnostic().and_then(|said| said.refusal.clone());
    assert!(matches!(&refusal, Some(SourceRefusal::HiddenServer { answer }) if answer.missing == "ReplicaID"));
}

/// A session keeps its number and its login time until its server ends. So whoever follows it needs the same server both times,
/// and both answers have to hide or show the start alike.
#[tokio::test]
async fn sessions_are_the_same_only_on_the_same_server() {
    let with_right = async |start: bool, physical: &str, right: i64| {
        let says = replace(&row(5), &epoch_fields(start));
        let physical = Val::Text(physical.into());
        let says = replace(&says, &[("physical_incarnation", physical), ("database_wide", Val::Int(right))]);
        let mut reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![says])]).with_generation(1);
        Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap()
    };
    let answered = async |start: bool, physical: &str| with_right(start, physical, 1).await;
    let (shown, hidden) = (answered(true, "one").await, answered(false, "one").await);
    assert!(shown.same_sessions(&answered(true, "one").await));
    assert!(hidden.same_sessions(&answered(false, "one").await));
    for (before, after) in [(&hidden, &answered(false, "two").await), (&shown, &answered(true, "two").await)] {
        assert!(!before.same_sessions(after), "another copy of the database");
    }
    assert!(!hidden.same_sessions(&shown) && !shown.same_sessions(&hidden));
    // The login got or lost the right to see everybody's sessions in between.
    let sees_only_itself = with_right(false, "one", 0).await;
    assert!(!hidden.same_sessions(&sees_only_itself) && !sees_only_itself.same_sessions(&hidden));
}

/// A database has one primary, so nobody has to ask which one it was. Of its copies there can be several.
#[tokio::test]
async fn a_copy_has_to_say_which_one_it_is_and_the_primary_does_not() {
    let answered = async |role: &str| {
        let says = replace(&row(5), &epoch_fields(false));
        let hidden = [
            ("updateability", Val::Text(role.into())),
            ("database_edition", Val::Text("Hyperscale".into())),
            ("replica_id", Val::Null),
        ];
        let mut reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![replace(&says, &hidden)])]);
        Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap()
    };
    assert!(answered("READ_WRITE").await.require_azure().is_ok());
    assert!(answered("READ_ONLY").await.require_azure().is_err());
}

/// Only rows can be from a server that hides its start. Where nothing was read, there is nothing to say about them.
#[test]
fn a_source_says_that_the_start_is_hidden_only_if_it_was_read() {
    let hidden = HiddenServer::without_its_start(UnplacedAnswer::new("sqlserver_start_time", Some("Premium")));
    let marked = |source: StateSourceCoverage| hidden.mark(source).hidden_start.is_some();
    assert!(marked(StateSourceCoverage::observed("requests".into(), 3, false)), "a part of the rows");
    assert!(marked(StateSourceCoverage::observed("requests".into(), 0, true)), "everything, and there was nothing");
    let refused = StateSourceCoverage::unavailable("requests".into(), culprit_model::ErrorCode::PermissionDenied, None);
    assert!(!marked(refused));
}

#[tokio::test]
async fn without_the_start_of_the_server_only_its_connection_proves_that_one_server_answered() {
    let hidden = replace(&row(5), &epoch_fields(false));
    let read = async |generation, last: NativeRow| {
        let reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![hidden.clone()]), Ok(vec![last])]);
        let mut reader = match generation {
            Some(generation) => reader.with_generation(generation),
            None => reader.without_generation(),
        };
        let before = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        let after = before.recheck(&mut reader, "fixture.invalid", 1433).await.unwrap();
        (before, after)
    };
    let (before, after) = read(Some(1), hidden.clone()).await;
    assert!(before.require_database().is_ok() && before.same_server_for_database(&after));
    let granted_in_between = read(Some(1), row(5)).await.1;
    assert!(granted_in_between.require_database().is_ok() && !before.same_server_for_database(&granted_in_between));
    let earlier = replace(&hidden, &[("observed_at", Val::Text("2019-01-01T06:00:00Z".into()))]);
    assert!(!before.same_server_for_database(&read(Some(1), earlier).await.1));
    let on_another_connection = read(Some(2), hidden.clone()).await.0;
    assert!(on_another_connection.require_database().is_ok());
    assert!(!before.same_server_for_database(&on_another_connection));
    for unknown in [None, Some(0)] {
        assert!(read(unknown, hidden.clone()).await.0.require_database().is_err());
    }
}
