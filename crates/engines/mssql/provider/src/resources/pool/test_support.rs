use crate::value::{Rec, Val};
pub(crate) use culprit_mssql_knowledge::resources::pool::fixture::identity_row;
use culprit_mssql_knowledge::resources::reads::history::pool::fixture::row;

pub(crate) fn pressure(at: &str) -> Rec {
    let sample = crate::resources::test_support::replace(
        &row(at),
        &[
            ("avg_cpu_percent", Val::Float(10.0)),
            ("avg_instance_cpu_percent", Val::Float(10.0)),
            ("avg_data_io_percent", Val::Float(10.0)),
            ("avg_log_write_percent", Val::Float(10.0)),
        ],
    );
    let mut fields = sample.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    fields.push(("observed_at", Val::Text(at.into())));
    Rec::of(&fields)
}
