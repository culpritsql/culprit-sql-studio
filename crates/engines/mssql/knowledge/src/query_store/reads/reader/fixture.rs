use crate::query_store::reads::reader::Reader;
use crate::query_store::reads::replicas::fixture::row as replica;
use crate::query_store::reads::window_sql::fixture::layout_row;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_model::NativeQueryIdentity;
use std::collections::HashMap;

pub fn layout() -> NativeRow {
    replace(&layout_row(), &[("replicas", Val::Int(1))])
}

pub fn lengths(definition: &NativeRow) -> NativeRow {
    NativeRow::of(
        &definition
            .columns()
            .filter(|(key, _)| matches!(*key, "id" | "source_bytes"))
            .map(|(key, value)| (key, value.clone()))
            .collect::<Vec<_>>(),
    )
}

pub fn reader(mut replies: Vec<ReadResult<Vec<NativeRow>>>) -> Reader<FakeRead> {
    let mut initial = vec![Ok(vec![layout()]), Ok(vec![replica(1, 1, None), replica(7, 2, None)])];
    initial.append(&mut replies);
    Reader::new(FakeRead::new(initial))
}

pub fn identities(definition: &NativeRow) -> HashMap<String, NativeQueryIdentity> {
    [("3".into(), crate::query_store::identity::query_identity(definition).unwrap())].into()
}
