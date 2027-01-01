use crate::activity::reads::held::fixture::{details, procedure};
use crate::activity::reads::held::page_targets::fixture::{
    ELSEWHERE, after_a_poll, answers_about, boxed_context, header, page_wait, participant, recordings_of, waiting_task,
    waits_elsewhere, waits_in,
};
use crate::activity::reads::roster::fixture::poll;
use crate::instance::fixture::{epoch, metadata};
use crate::reads::{Answers, refused};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_model::SharedResourceIdentity;

pub const AT: &str = "2020-01-01T06:00:00Z";

/// A request waits for the page of a table in tempdb, and a task for one that says which pages are free. The last server
/// refuses to say anything about its tempdb.
pub fn recordings() -> Vec<Answers> {
    let request = on_a_server(&page_wait(42, "PAGELATCH_EX", "2:1:4144"));
    let task = replace(&waiting_task(42, "2:1:4144"), &[("sql_handle", procedure())]);
    let of_request = waits_for(table_of_everybody(), request);
    let refusing = refuses_tempdb(of_request.clone());
    vec![of_request, waits_for(tempdb_header(0), on_a_server(&task)), refusing]
}

/// A poll saw one request wait for the page of a table in tempdb. The second one runs a procedure, and the third one has a
/// server that says nothing about its tempdb. A poll of the whole server also sees who waits for a page of any database.
pub fn recordings_of_one_request() -> Vec<Answers> {
    let request = page_wait(42, "PAGELATCH_EX", "2:1:4144");
    let in_procedure = replace(&request, &[("sql_handle", procedure())]);
    let of = |request| {
        let answers = waits_for(table_of_everybody(), request);
        [poll(waits_in(&answers)), answers].concat()
    };
    let of_a_server = |page| on_a_server(&page_wait(42, "PAGELATCH_EX", page));
    vec![
        of(request.clone()),
        of(in_procedure),
        refuses_tempdb(of(request)),
        after_a_poll(recordings_of(of_a_server("7:1:4144"))),
        after_a_poll(waits_elsewhere(of_a_server(ELSEWHERE))),
    ]
}

/// A poll saw the task of a request wait for the page that says which are free.
pub fn recording_of_tasks() -> Answers {
    let answers = of_a_task(waiting_task(42, "2:1:4144"));
    [poll(waits_in(&answers)), answers].concat()
}

/// The answers about a page of tempdb that says which are free.
pub fn of_a_task(wait: NativeRow) -> Answers {
    waits_for(tempdb_header(0), wait)
}

fn refuses_tempdb(mut answers: Answers) -> Answers {
    answers.retain(|(parts, _)| parts.first() != Some(&TEMPDB));
    answers.push((&[TEMPDB], refused()));
    answers
}

const TEMPDB: &str = "tempdb_database_id";

/// The parameter that names the only file of these pages.
const FIRST_FILE: &str = "\n    1";

fn waits_for(header: NativeRow, wait: NativeRow) -> Answers {
    let mut answers: Answers = vec![
        (&["sys.dm_db_page_info("], vec![header]),
        (&[TEMPDB, FIRST_FILE], vec![tempdb(Some(1))]),
        (&[TEMPDB], vec![tempdb(None)]),
    ];
    answers.extend(answers_about(vec![wait]));
    answers
}

/// A page of an ordinary table that somebody created in tempdb. The read finds no temporary table, whose number is negative.
fn table_of_everybody() -> NativeRow {
    replace(
        &header(0, 4144),
        &[
            ("target_database_id", Val::Int(2)),
            ("database_id", Val::Int(2)),
            ("file_guid", Val::Text("native-tempdb-file".into())),
            ("object_name", Val::Text("work".into())),
        ],
    )
}

pub async fn resource() -> SharedResourceIdentity {
    crate::instance::read(&mut FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)])]))
        .await
        .unwrap()
        .0
        .identity
}

pub fn tempdb(file: Option<u32>) -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("tempdb_database_id", Val::Int(2)),
        ("tempdb_name", Val::Text("tempdb".into())),
        ("tempdb_created_without_offset", Val::Text("2020-01-01T04:00:00".into())),
        ("tempdb_database_guid", Val::Text("native-tempdb-guid".into())),
        ("tempdb_recovery_fork_guid", Val::Text("native-tempdb-recovery-fork".into())),
        ("tempdb_page_permission", Val::Int(1)),
        ("selected_file_id", file.map_or(Val::Null, |file| Val::Int(i64::from(file)))),
        ("file_guid", file.map_or(Val::Null, |_| Val::Text("native-tempdb-file".into()))),
        ("file_create_lsn", file.map_or(Val::Null, |_| Val::Text("0".into()))),
        ("file_type", file.map_or(Val::Null, |_| Val::Int(0))),
        ("file_state", file.map_or(Val::Null, |_| Val::Int(0))),
    ])
}

pub fn wait() -> NativeRow {
    replace(&page_wait(42, "PAGELATCH_EX", "2:1:4144"), &[("edition", Val::Int(3)), ("major", Val::Int(16))])
}

pub fn tempdb_header(ordinal: usize) -> NativeRow {
    replace(
        &header(ordinal, 4144),
        &[
            ("target_database_id", Val::Int(2)),
            ("database_id", Val::Int(2)),
            ("file_guid", Val::Text("native-tempdb-file".into())),
            ("page_type", Val::Int(11)),
            ("object_id", Val::Null),
            ("index_id", Val::Null),
            ("partition_id", Val::Null),
            ("alloc_unit_id", Val::Null),
        ],
    )
}

/// The same request in an answer about the whole server.
pub fn on_a_server(wait: &NativeRow) -> NativeRow {
    replace(wait, &[("scope_basis", Val::Int(6))])
}

pub fn replies_about_a_server() -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut replies = replies();
    replies[4] = Ok(vec![on_a_server(&wait())]);
    replies
}

/// The first proof is four calls, and the last one has the same four answers in one.
pub fn replies() -> Vec<ReadResult<Vec<NativeRow>>> {
    let wait = wait();
    vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
        Ok(vec![tempdb(None)]),
        Ok(vec![wait.clone()]),
        Ok(vec![participant(0, &wait)]),
        Ok(vec![tempdb_header(0)]),
        Ok(vec![details(0, "INSERT dbo.work VALUES(1)")]),
        Ok(vec![tempdb_header(0)]),
        Ok(vec![participant(0, &wait)]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
        Ok(vec![tempdb(None)]),
    ]
}
