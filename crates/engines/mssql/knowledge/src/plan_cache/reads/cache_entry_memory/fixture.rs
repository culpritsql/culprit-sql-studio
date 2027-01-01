use crate::plan_cache::memory::CacheEntryMemoryFocus;
use crate::plan_cache::reads::cached_statements;
use crate::plan_cache::reads::{grants, relational_inputs::sql::VERIFY};
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use culprit_protocol::NativeReadContext;

pub const AT: &str = "2020-01-01T06:00:00Z";

pub fn statement_row(start: i64, end: i64) -> NativeRow {
    let batch = "SELECT 1;SELECT 2";
    let row = replace(
        &crate::plan_cache::reads::grants::fixture::row(),
        &[
            ("statement_start_offset", Val::Int(start)),
            ("statement_end_offset", Val::Int(end)),
            ("source_text_bytes", Val::Int(batch.len() as i64 * 2)),
            ("text_prefix", Val::Text(batch.into())),
        ],
    );
    let mut columns = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.extend([("row_kind", Val::Text("statement".into())), ("observed_at", Val::Text(AT.into()))]);
    NativeRow::of(&columns)
}

/// The only statement of the recorded entry.
pub fn recorded_statement() -> NativeRow {
    let text = format!("SELECT '{CUSTOMER_VALUE}'");
    let text = [("source_text_bytes", Val::Int(text.len() as i64 * 2)), ("text_prefix", Val::Text(text))];
    replace(&statement_row(0, -1), &text)
}

/// The grants that name a statement, and the entry that has it.
pub fn recordings() -> Vec<Answers> {
    let statement = recorded_statement();
    let entry = native_rows_of(vec![statement.clone()]);
    let is_entry = |row: &&NativeRow| row.get("size_in_bytes").is_some();
    let bound = entry.iter().find(is_entry).unwrap().clone();
    vec![vec![
        (&["@selection xml"], entry),
        (&[VERIFY], vec![bound]),
        (&["AS metadata_visibility"], vec![grants::fixture::layout_row(true, &grants::COLUMNS)]),
        (&["qs.plan_handle"], vec![statement]),
    ]]
}

pub fn native_rows() -> Vec<NativeRow> {
    native_rows_of(vec![statement_row(0, 14), statement_row(18, -1)])
}

/// The entry that has these statements.
fn native_rows_of(statements: Vec<NativeRow>) -> Vec<NativeRow> {
    let context = cached_statements::context(&statement_row(0, 14)).unwrap();
    let mut rows =
        vec![NativeRow::of(&[("row_kind", Val::Text("clock".into())), ("observed_at", Val::Text(AT.into()))])];
    rows.extend(statements);
    rows.extend([
        NativeRow::of(&[
            ("row_kind", Val::Text("entry".into())),
            ("observed_at", Val::Text(AT.into())),
            ("plan_handle", Val::Text(context.identity.plan_handle.for_the_server().unwrap().into())),
            ("sql_handle", Val::Text(context.identity.sql_handle.for_the_server().unwrap().into())),
            ("size_in_bytes", Val::Int(32768)),
            ("cacheobjtype", Val::Text("Compiled Plan".into())),
            ("objtype", Val::Text("Proc".into())),
            ("usecounts", Val::Int(1)),
            ("refcounts", Val::Int(2)),
        ]),
        NativeRow::of(&[
            ("row_kind", Val::Text("key".into())),
            ("plan_handle", Val::Text(context.identity.plan_handle.for_the_server().unwrap().into())),
            ("attribute_name", Val::Text("set_options".into())),
            ("native_type", Val::Text("int".into())),
            ("attribute_value", Val::Text("251".into())),
        ]),
    ]);
    rows
}

pub async fn focus() -> CacheEntryMemoryFocus {
    let mut reader = FakeRead::new(vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![crate::plan_cache::reads::grants::fixture::authority(AT)]),
    ]);
    let owner = crate::local_source::Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    CacheEntryMemoryFocus {
        context: NativeReadContext {
            target: owner.activity.database.clone().into(),
            partition: owner.source_partition().unwrap(),
            observed_from: AT.into(),
            observed_until: AT.into(),
            database_writable: Some(true),
        },
        statements: vec![
            cached_statements::context(&statement_row(0, 14)).unwrap(),
            cached_statements::context(&statement_row(18, -1)).unwrap(),
        ],
    }
}
