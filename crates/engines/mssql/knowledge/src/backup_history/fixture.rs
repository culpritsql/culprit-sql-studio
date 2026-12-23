use crate::row::{NativeRow, Val};

pub const DATABASE: &str = "10000000-0000-0000-0000-000000000001";

pub const PHYSICAL: &str = "40000000-0000-0000-0000-000000000004";

pub fn azure_authority() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text(DATABASE.into())),
        ("physical_incarnation", Val::Text(PHYSICAL.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}
