//! What a database answers about its load, its log and the queries that it compiled.
use super::*;
use crate::telemetry::held::tests::server::{Answer, Server};
use culprit_mssql_knowledge::{query_store, resources::hyperscale_log_components};

const AT: &str = "2020-01-01T06:02:00Z";

/// The load of a server, then its database and its clock.
pub(super) fn admitted() -> Vec<Answer> {
    vec![
        (&["sys.dm_db_resource_stats"], vec![pressure()]),
        (
            &["scheduler_population_rows"],
            vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()],
        ),
    ]
}

pub(super) fn in_this_database(row: &Rec) -> Rec {
    replace(row, &[("database_id", Val::Int(7))])
}

pub(in crate::telemetry) fn logical_answers(server: Server, kind: LogicalRead) -> Vec<Answer> {
    let row = match kind {
        LogicalRead::QueryCompilation => query_store::reads::fixture::compilation_row(),
        LogicalRead::HyperscaleLogComponents => in_this_database(&hyperscale_log_components::fixture::native_row()),
    };
    let layout = in_this_database(&hyperscale_log_components::fixture::layout_row());
    let mut answers = admitted();
    answers.extend::<[Answer; 7]>([
        (&["actual_state_desc"], vec![Rec::of(&[("actual_state_desc", Val::Text("READ_WRITE".into()))])]),
        (&["AS supported_columns"], vec![layout]),
        (&["AS configured_max_log_rate_bps"], vec![row.clone()]),
        (&["sys.dm_user_db_resource_governance"], vec![identity()]),
        (&["SYSUTCDATETIME()", "AS metadata_visibility"], vec![clock(AT)]),
        (&["AS int) AS edition"], vec![Rec::of(&[("edition", Val::Int(server.edition()))])]),
        (&[], vec![row]),
    ]);
    answers
}
