mod cache_lists;
pub(in crate::telemetry) mod declared;
mod hyperscale_log_components;
mod native_catalog;
mod page_cost;
mod source_read;
mod stopped_read;
use super::{fixture_stream::*, *};
use crate::{
    read::{ReadBatch, ReadResult},
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};

fn identity() -> Rec {
    Rec::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}
