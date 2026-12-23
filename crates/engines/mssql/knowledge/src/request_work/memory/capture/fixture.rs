use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::memory::fixture::{columns, context, row};
use crate::row::{NativeRow, Val, replace};

pub fn native_row() -> NativeRow {
    replace(
        &row(),
        &[
            ("wait_type", Val::Text("RESOURCE_SEMAPHORE".into())),
            ("blocking_session_id", Val::Int(0)),
            ("grant_granted_without_offset", Val::Null),
            ("grant_granted_memory_kb", Val::Null),
            ("grant_wait_time_ms", Val::Int(40000)),
        ],
    )
}

pub fn replies(rows: Vec<NativeRow>, enrich: bool) -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
    let mut values = vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(rows),
    ];
    if enrich {
        values.push(Ok(vec![details(42, "SELECT * FROM dbo.orders WHERE id=42")]));
    }
    values.push(Ok(vec![context()]));
    values
}
