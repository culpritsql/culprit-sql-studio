//! A poll of a whole server shows requests and tasks that wait for pages of any database. The connection has the catalog of
//! only one of them.
use super::paired::selectors;
use crate::activity::reads::held::fixture::{details, metadata as native_metadata};
use crate::activity::reads::held::{
    ActivityReader, IdentityDetail, ReadOptions, database_context,
    page_targets::{
        fixture::{OTHER_DATABASE, boxed_context, header, header_elsewhere, name_elsewhere, page_wait, waiting_task},
        holders::fixture::{blocked, point},
        shared_tempdb::fixture::{on_a_server, resource, tempdb, tempdb_header},
        task_waits::fixture::checks_of,
    },
};
use crate::instance::fixture::{epoch, metadata};
use crate::request_work::page_waits::{
    PageTargetScope, PageWaitResolution,
    capture::fixture::{lookup, lookup_with},
    holders::{HolderLookup, PageTaskHolderRelation},
    writers::PageWriterTargetState,
};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::{FakeRead, refusal};
use crate::sql_parameter::SqlParameter;
use culprit_model::{ActivityScopeBasis, MeasurementScope, error::ErrorCode};
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionTarget, NativeReadContext, SourcePartition, SourceShutdown,
};

fn native_reader(replies: Vec<ReadResult<Vec<NativeRow>>>) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    )
}

fn proof() -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![boxed_context()])]
}

async fn poll() -> NativeReadContext {
    poll_of(proof()).await
}

/// What the poll of a server says about itself. It has no role, because only a database has one.
async fn poll_of(proof: Vec<ReadResult<Vec<NativeRow>>>) -> NativeReadContext {
    let native = database_context::initial(&mut native_reader(proof)).await.unwrap();
    let at = native.capture_context().unwrap().at;
    let resource = resource().await;
    let epoch = native.instance.as_ref().unwrap().capture_epoch().unwrap();
    NativeReadContext {
        target: CollectionTarget::Shared(resource.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(resource), epoch: Some(epoch) },
        observed_from: at.clone(),
        observed_until: at,
        database_writable: None,
    }
}

fn boxed(row: &NativeRow) -> NativeRow {
    replace(&on_a_server(row), &[("edition", Val::Int(3)), ("major", Val::Int(16))])
}

/// One task each for a page of tempdb, of the connected database, of another one, and for a page that says by its number
/// what it is.
fn tasks() -> Vec<NativeRow> {
    ["2:1:4144", "7:1:4145", "9:1:500", "9:1:2"]
        .into_iter()
        .zip(42..)
        .map(|(page, session)| {
            let database = if page.starts_with('9') { OTHER_DATABASE } else { 7 };
            replace(&boxed(&waiting_task(session, page)), &[("request_database_id", Val::Int(database))])
        })
        .collect()
}

/// `elsewhere` answers what is asked about the page of the other database: what it is, and then what its table is called.
fn replies(elsewhere: Vec<ReadResult<Vec<NativeRow>>>) -> Vec<ReadResult<Vec<NativeRow>>> {
    let (tasks, mut replies) = (tasks(), proof());
    replies.extend([Ok(vec![tempdb(None)]), Ok(tasks.clone()), Ok(checks_of(&tasks)), Ok(vec![header(0, 4145)])]);
    replies.extend(elsewhere);
    replies.extend([
        Ok(vec![tempdb_header(0)]),
        Ok(vec![details(0, "UPDATE dbo.orders SET customer=1")]),
        Ok(vec![tempdb_header(0)]),
        Ok(checks_of(&tasks)),
    ]);
    replies.extend(proof());
    // The files of tempdb are only known, and asked for, once the answer has a page of it.
    replies.push(Ok(vec![tempdb(None)]));
    replies
}

#[tokio::test]
async fn a_question_about_a_server_finds_the_pages_of_every_database() {
    let original = poll().await;
    let mut native = native_reader(replies(vec![Ok(vec![header_elsewhere()]), Ok(vec![name_elsewhere(None)])]));
    let captured = native.capture_paired_page_wait_targets(&original, &selectors(&tasks())).await.unwrap();
    assert_eq!(captured.collection_target(), original.target);
    let [in_tempdb, connected, elsewhere, allocation] = captured.snapshot.observations.as_slice() else {
        panic!("one row for each task")
    };
    for row in &captured.snapshot.observations {
        assert_eq!(row.request.scope, ActivityScopeBasis::InstanceMember);
        assert!(row.is_valid(), "{row:?}");
    }
    assert!(matches!(in_tempdb.target.as_ref().unwrap().scope, PageTargetScope::SharedResource { .. }));
    for read_once in [connected, elsewhere, allocation] {
        assert_eq!((read_once.resolution, &read_once.target), (PageWaitResolution::ReadOnce, &None));
    }
    let owner = connected.read_once.as_ref().unwrap().owner().unwrap();
    assert_eq!(owner.name, "orders", "the connected database has its catalog at hand");
    let found = elsewhere.read_once.as_ref().unwrap();
    assert!(found.owner().is_none());
    assert_eq!(found.lookup().unwrap().command, "SELECT OBJECT_NAME(9007199, 9)");
    assert!(allocation.read_once.is_none(), "its number says it");

    // SQL Server says who holds a page of any database, so each of these tasks can be asked about.
    assert!(captured.snapshot.observations.iter().all(|row| row.supports_task_holders(&original.target)));

    let asked: Vec<_> =
        native.session().calls.iter().filter(|call| call.sql.contains("sys.dm_db_page_info(")).collect();
    let pages = |page: &str| [SqlParameter::Text(page.into())];
    assert_eq!(asked[0].parameters, pages("    7    1       4145"));
    assert_eq!(asked[1].parameters, pages("    9    1        500"));
    assert!(asked[1].sql.contains("sys.dm_io_virtual_file_stats") && !asked[1].sql.contains("all_objects"));
    assert_eq!(
        asked[2..].iter().map(|call| call.parameters.as_slice()).collect::<Vec<_>>(),
        [pages("    2    1       4144"), pages("    2    1       4144"),]
    );
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

/// SQL Server names the object of a page since 2019. Before that the answer says who waits, and still comes from the server
/// that was polled, not from the database that the connection happens to be in.
#[tokio::test]
async fn an_older_server_says_who_waits_and_answers_for_all_of_itself() {
    let older = |row: &NativeRow| replace(row, &[("major", Val::Int(14))]);
    let proof = || {
        let platform = replace(&metadata(), &[("major", Val::Text("14".into()))]);
        let database = replace(&older(&boxed_context()), &[("page_info_available", Val::Int(0))]);
        vec![Ok(vec![platform]), Ok(vec![epoch(100)]), Ok(vec![database])]
    };
    let original = poll_of(proof()).await;
    let tasks: Vec<_> = tasks().iter().map(older).collect();
    let mut script = proof();
    script.push(Ok(tasks.clone()));
    script.extend(proof());
    let mut native = native_reader(script);
    let captured = native.capture_paired_page_wait_targets(&original, &selectors(&tasks)).await.unwrap();
    assert_eq!(captured.collection_target(), original.target);
    assert_eq!(captured.source_partition().unwrap(), original.partition);
    assert_eq!(captured.database_writable(), None);
    let waits = &captured.snapshot.observations;
    assert_eq!(waits.len(), tasks.len());
    assert!(waits.iter().all(|wait| wait.resolution == PageWaitResolution::Unsupported && wait.task_wait.is_some()));
}

#[tokio::test]
async fn a_database_that_refuses_its_pages_costs_only_their_owners() {
    let refused = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut native = native_reader(replies(vec![refused]));
    let captured = native.capture_paired_page_wait_targets(&poll().await, &selectors(&tasks())).await.unwrap().snapshot;
    let resolutions: Vec<_> = captured.observations.iter().map(|row| row.resolution).collect();
    assert_eq!(
        resolutions,
        [
            PageWaitResolution::ObservedAtBothBounds,
            PageWaitResolution::ReadOnce,
            PageWaitResolution::PermissionDenied,
            PageWaitResolution::ReadOnce,
        ]
    );
    assert!(captured.observations.iter().all(|row| row.is_valid() && row.task_wait.is_some()), "every wait stays");
}

#[tokio::test]
async fn the_answer_comes_from_the_same_server_in_the_same_run() {
    for changed in ["member", "epoch"] {
        let mut original = poll().await;
        let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) } = &mut original.partition
        else {
            panic!("the poll of a server")
        };
        if changed == "epoch" {
            *epoch = "before-a-restart".into();
        } else {
            member.native.id = "another-server".into();
            original.target = CollectionTarget::Shared(member.clone());
        }
        let mut native = native_reader(replies(vec![Ok(vec![header_elsewhere()]), Ok(vec![name_elsewhere(None)])]));
        let error = native.capture_paired_page_wait_targets(&original, &selectors(&tasks())).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{changed}");
        assert!(!native.session().calls.iter().any(|call| call.sql.contains("sys.dm_db_page_info(")));
    }
}

/// A page of another database belongs to a table there. SQL Server says its name to a login that may see it. Nothing else may
/// get lost if it doesn't.
#[tokio::test]
async fn a_table_of_another_database_has_its_name_or_says_how_to_find_it() {
    let refused = || Err(refusal(ErrorCode::QueryFailed, 1222));
    for (named, answer) in [
        (true, Ok(vec![name_elsewhere(Some("orders"))])),
        (false, Ok(vec![name_elsewhere(None)])),
        (false, Ok(vec![])),
        (false, refused()),
    ] {
        let mut native = native_reader(replies(vec![Ok(vec![header_elsewhere()]), answer]));
        let captured = native.capture_paired_page_wait_targets(&poll().await, &selectors(&tasks())).await.unwrap();
        let [_, _, elsewhere, _] = captured.snapshot.observations.as_slice() else { panic!("one row for each task") };
        assert!(elsewhere.is_valid() && elsewhere.target.is_none(), "{elsewhere:?}");
        let read = elsewhere.read_once.as_ref().unwrap();
        let owner = read.owner().map(|table| (table.schema.as_str(), table.name.as_str(), table.index_name.as_deref()));
        assert_eq!(owner, named.then_some(("sales", "orders", None)));
        assert_eq!(read.lookup().is_some(), !named);
        let asked = native.session().calls.iter().find(|call| call.sql.contains("OBJECT_SCHEMA_NAME(")).unwrap();
        let parameters = ["    9    9007199", ":9:9007199."].map(|text| SqlParameter::Text(text.into()));
        assert_eq!(asked.parameters, parameters);
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }

    let another = replace(&name_elsewhere(Some("orders")), &[("object_id", Val::Int(5))]);
    let mut native = native_reader(replies(vec![Ok(vec![header_elsewhere()]), Ok(vec![another])]));
    let answer = native.capture_paired_page_wait_targets(&poll().await, &selectors(&tasks())).await;
    assert!(answer.is_err(), "nobody asked for that table");
}

/// The poll of a server saw one request wait for a page. The connection of the question can be in another database.
#[tokio::test]
async fn a_request_of_a_server_is_followed_to_its_page_in_any_database() {
    let server = poll().await;
    for (page, connected) in [("9:1:500", false), ("7:1:4145", true)] {
        let database = if connected { 7 } else { OTHER_DATABASE };
        let wait =
            replace(&boxed(&page_wait(42, "PAGELATCH_EX", page)), &[("request_database_id", Val::Int(database))]);
        let asked = lookup_with(
            &lookup(&replace(&page_wait(42, "PAGELATCH_EX", page), &[("request_database_id", Val::Int(database))])),
            Some(server.target.clone()),
            Some(server.partition.clone()),
            Some(None),
            None,
            server.partition.native_epoch().map(str::to_owned),
        );
        let mut script = proof();
        script.extend([Ok(vec![tempdb(None)]), Ok(vec![wait.clone()])]);
        script.extend(match connected {
            true => vec![Ok(vec![header(0, 4145)])],
            false => vec![Ok(vec![header_elsewhere()]), Ok(vec![name_elsewhere(None)])],
        });
        script.extend(proof());
        script.push(Ok(vec![tempdb(None)]));
        let mut native = native_reader(script);
        let CollectionTarget::Shared(resource) = &server.target else { panic!("a server") };
        let (_, check) = native.read_page_wait_focus(&asked, Some((resource, &server.partition))).await.unwrap();
        let answer = check.page.expect("the page that the request waited for");
        assert_eq!(answer.resolution, PageWaitResolution::ReadOnce, "{page}");
        let read = answer.read.unwrap();
        assert_eq!(read.owner().is_some(), connected, "{page}");
        assert_eq!(read.lookup().is_some(), !connected, "{page}");
        let is_elsewhere = |sql: &str| sql.contains("sys.dm_io_virtual_file_stats");
        assert_eq!(native.session().calls.iter().any(|call| is_elsewhere(&call.sql)), !connected, "{page}");
    }
}

/// SQL Server names who holds a page without saying what the page is. So the holder and its statement are known for a page of
/// any database, and only what the page belongs to is a number.
#[tokio::test]
async fn who_holds_the_page_of_a_task_is_known_in_any_database() {
    let server = poll().await;
    let in_database = |row: &NativeRow, database| replace(&boxed(row), &[("request_database_id", Val::Int(database))]);
    let task = blocked(&in_database(&waiting_task(42, "9:1:500"), OTHER_DATABASE));
    let owner = in_database(&native_metadata(43), OTHER_DATABASE);
    let checks = || Ok(checks_of(std::slice::from_ref(&task)));
    let begins = || {
        let mut replies = proof();
        replies.push(Ok(vec![tempdb(None)]));
        replies
    };

    let mut script = begins();
    let named = || [Ok(vec![header_elsewhere()]), Ok(vec![name_elsewhere(None)])];
    script.extend([Ok(vec![task.clone()]), checks()]);
    script.extend(named());
    script.extend([Ok(vec![details(0, "SELECT customer FROM dbo.orders")]), checks()]);
    script.extend(begins());
    let mut native = native_reader(script);
    let asked = selectors(std::slice::from_ref(&task));
    let found = native.capture_paired_page_wait_targets(&server, &asked).await.unwrap().snapshot;
    let [page] = found.observations.as_slice() else { panic!("one task waits") };
    let lookup = HolderLookup {
        origin: RequestOrigin {
            target: &server.target,
            partition: &server.partition,
            database_writable: None,
            observed_at: &server.observed_until,
            actor: &page.request.key,
            statement_identity: page.statement_identity.as_ref(),
            code: None,
        }
        .into_owned(),
        epoch: server.partition.native_epoch().map(str::to_owned),
        query_hash: page.request.query_hash.clone(),
        participant_wait_type: page.request.wait.as_ref().and_then(|wait| wait.native_type.clone()),
        key: culprit_model::plan::digest(b"native-holder-focus"),
        address: page.observed_address.unwrap(),
        task: page.task_wait.clone().unwrap(),
        target: None,
        original_observed_until: page.observed_until.clone(),
    };

    for (holder, state) in
        [(Some(owner.clone()), PageWriterTargetState::NotCompared), (None, PageWriterTargetState::NoLongerObserved)]
    {
        let point = |owner: Option<&NativeRow>| match owner {
            Some(owner) => point(&task, std::slice::from_ref(owner)),
            None => point(&in_database(&page_wait(42, "CXCONSUMER", ""), OTHER_DATABASE), &[]),
        };
        let mut script = begins();
        script.extend([Ok(point(Some(&owner))), checks()]);
        script.extend(named());
        script.extend([Ok(vec![details(0, "SELECT customer FROM dbo.orders")]), checks()]);
        script.extend(begins());
        script.push(Ok(vec![details(0, "INSERT dbo.orders(customer) VALUES(1)")]));
        script.push(Ok(point(holder.as_ref())));
        script.extend(begins());
        let mut native = native_reader(script);
        let read = native.read_page_task_holders(&lookup, |_, _| Ok(0)).await.unwrap().read;
        assert_eq!((&read.context.target, read.context.database_writable), (&server.target, None));
        assert_eq!(read.observation.target_state, state);
        assert!(read.observation.is_valid(), "{state:?}");
        assert_eq!(read.observation.measured_in(), MeasurementScope::Server);
        let before = &read.observation.before.holder;
        assert_eq!(before.relation, PageTaskHolderRelation::QualifiedRequest, "{state:?}");
        let request = before.request.as_ref().unwrap();
        assert_eq!((request.key.session.id.as_str(), request.statement.is_available()), ("43", true));
        assert_eq!(request.scope, ActivityScopeBasis::InstanceMember);
        let looks = native.session().calls.iter().filter(|call| call.sql.contains("holder_task_address"));
        assert!(looks.map(|call| call.parameters.last()).eq([Some(&SqlParameter::Integer(0)); 2]));
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}
