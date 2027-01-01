use crate::database_identity::azure::AzureDatabase;
use crate::resources::reads::history::fixture::latest_row;
use crate::row::{NativeRow, Val, replace};
use crate::subject;
use culprit_model::DatabaseIdentity;
use culprit_protocol::CollectionBudget;

pub fn database_context() -> subject::Identity {
    let mut database = DatabaseIdentity::server(crate::ID, "sample", "fixture.invalid", 1433, None);
    database.incarnation = Some("logical-guid".into());
    subject::Identity::Database(AzureDatabase::Primary { database, physical: "physical-guid".into() })
}

pub fn pressure(high: bool) -> NativeRow {
    replace(
        &latest_row("2020-01-01T06:01:30Z"),
        &[
            ("avg_instance_cpu_percent", Val::Float(if high { 90.0 } else { 10.0 })),
            ("max_worker_percent", Val::Float(10.0)),
            ("avg_data_io_percent", Val::Float(10.0)),
            ("avg_log_write_percent", Val::Float(10.0)),
        ],
    )
}

pub fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 2, ..Default::default() }
}
