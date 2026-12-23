use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::page_targets::fixture::{boxed_context, header, page_wait, participant};
use crate::instance::fixture::{epoch, metadata};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_model::SharedResourceIdentity;

pub const AT: &str = "2020-01-01T06:00:00Z";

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
        Ok(vec![details(42, "INSERT dbo.work VALUES(1)")]),
        Ok(vec![tempdb_header(0)]),
        Ok(vec![participant(0, &wait)]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![boxed_context()]),
        Ok(vec![tempdb(None)]),
    ]
}
