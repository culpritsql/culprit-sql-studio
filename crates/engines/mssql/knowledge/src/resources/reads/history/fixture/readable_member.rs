//! A readable member of a Hyperscale database. Its history says nothing about who read it.
use super::{RECORDED_AT, inventory_row, recorded_inventory, row, window_of};
use crate::reads::Answers;
use crate::row::{NativeRow, Val, replace};

pub const LOGICAL: &str = "11111111-1111-1111-1111-111111111111";
pub const PHYSICAL: &str = "22222222-2222-2222-2222-222222222222";
pub const REPLICA: &str = "91487244-730d-4b83-8e49-d482241c7288";

pub fn governance() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text(LOGICAL.into())),
        ("physical_incarnation", Val::Text(PHYSICAL.into())),
        ("updateability", Val::Text("READ_ONLY".into())),
    ])
}

pub fn authority(at: &str) -> NativeRow {
    replace(
        &crate::activity::reads::held::database_context::fixture::row(5),
        &[
            ("incarnation", Val::Text(LOGICAL.into())),
            ("physical_incarnation", Val::Text(PHYSICAL.into())),
            ("updateability", Val::Text("READ_ONLY".into())),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}

pub fn inventory(role: i64) -> NativeRow {
    replace(&inventory_row(), &[("replica_role", Val::Int(role))])
}

pub fn sample(at: &str, role: i64) -> NativeRow {
    replace(
        &row(at),
        &[
            ("database_edition", Val::Text("Hyperscale".into())),
            ("replica_id", Val::Text(REPLICA.into())),
            ("replica_role", Val::Int(role)),
        ],
    )
}

/// It proves itself in its own way, so it answers these questions too.
pub fn recorded() -> Answers {
    let secondary = replace(&recorded_inventory(), &[("replica_role", Val::Int(1))]);
    let mut answers = window_of(secondary, RECORDED_AT.map(|at| sample(at, 1)));
    answers.push((&["sys.dm_user_db_resource_governance WHERE database_id=DB_ID()"], vec![governance()]));
    answers.push((&["AS catalog_database_name"], vec![authority(RECORDED_AT[1])]));
    answers
}
