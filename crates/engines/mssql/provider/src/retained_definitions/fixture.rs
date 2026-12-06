//! Native result rows shared by the decoder and scripted cache reader.
use crate::value::{Rec, Val};

pub(crate) fn feature(visible: i64, present: i64) -> Rec {
    Rec::of(&[
        ("metadata_visibility", Val::Int(visible)),
        ("last_actual", Val::Int(present)),
        ("live_xml", Val::Int(1)),
        ("profiles", Val::Int(1)),
    ])
}
