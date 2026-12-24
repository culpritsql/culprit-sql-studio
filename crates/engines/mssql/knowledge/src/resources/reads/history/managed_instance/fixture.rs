use crate::resources::managed_instance::layout;
use crate::row::{NativeRow, Val};

pub fn layout_rows() -> Vec<NativeRow> {
    layout::Field::ALL
        .into_iter()
        .map(|field| {
            let (kind, length, precision, scale) = match field {
                layout::Field::Start => (42, 8, 27, 7),
                layout::Field::End => (61, 8, 23, 3),
                layout::Field::Cpu => (106, 5, 5, 2),
                layout::Field::Used => (106, 9, 18, 2),
                layout::Field::Cores => (56, 4, 10, 0),
                layout::Field::Reserved | layout::Field::Requests | layout::Field::Read | layout::Field::Written => {
                    (127, 8, 19, 0)
                }
                _ => (231, 256, 0, 0),
            };
            NativeRow::of(&[
                ("server_state", Val::Int(1)),
                ("server_performance_state", Val::Int(1)),
                ("native_object_id", Val::Int(99)),
                ("native_column", Val::Text(field.name().into())),
                ("native_type", Val::Int(kind)),
                ("native_length", Val::Int(length)),
                ("native_precision", Val::Int(precision)),
                ("native_scale", Val::Int(scale)),
            ])
        })
        .collect()
}
