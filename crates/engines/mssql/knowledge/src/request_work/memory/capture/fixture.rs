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

/// One row of the list of everybody in the queue.
pub fn listed(session: i64, granted: Option<i64>, next: bool) -> NativeRow {
    NativeRow::of(&[
        ("session_id", Val::Int(session)),
        ("request_id", Val::Int(0)),
        ("pool_id", Val::Int(2)),
        ("request_group_id", Val::Int(7)),
        ("semaphore_id", Val::Int(0)),
        ("granted_memory_kb", granted.map_or(Val::Null, Val::Int)),
        ("is_next_candidate", Val::Int(next.into())),
    ])
}

/// The full row of another request in the same queue.
pub fn native_row_of(session: i64) -> NativeRow {
    replace(&native_row(), &[("session_id", Val::Int(session)), ("grant_session_id", Val::Int(session))])
}

/// What the server answers when more than `described` requests have or await memory. The last list is what the second
/// query still finds of those who were chosen.
pub fn crowded(
    described: usize,
    everybody: Vec<NativeRow>,
    found: Vec<NativeRow>,
) -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
    let mut values = replies((0..=described as i64).map(|at| native_row_of(1000 + at)).collect(), true);
    values.splice(4..4, [Ok(everybody), Ok(found)]);
    values
}

pub fn replies(rows: Vec<NativeRow>, enrich: bool) -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
    let mut values = vec![
        Ok(vec![crate::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![context()]),
        Ok(columns()),
        Ok(rows),
    ];
    if enrich {
        values.push(Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]));
    }
    values.push(Ok(vec![context()]));
    values
}
