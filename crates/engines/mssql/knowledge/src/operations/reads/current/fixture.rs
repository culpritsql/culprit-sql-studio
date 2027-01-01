//! What a database, a server and an elastic pool answer when every family of their current state can be read.
use crate::catalog::reads::database_properties;
use crate::operations::reads::fixture::{
    files, sequence_row, space_row, temp_log_layout_row, temp_log_row, temp_space_row,
};
use crate::operations::reads::version_store::{self, persistent};
use crate::operations::reads::{log, open_transactions, queues};
use crate::plan_cache::reads::cache_entry_memory::fixture::AT;
use crate::reads::{Answers, RECORDED_DATABASE};
use crate::request_work::compiler;
use crate::resources::reads::storage_io::fixture::storage_io_row;
use crate::resources::reads::{memory_clerks, performance, processors, schedulers, tempdb_metadata_memory};
use crate::row::{NativeRow, Val, replace};

/// One whose server says the limits of its log, and one whose server doesn't know them.
pub(super) fn databases() -> Vec<Answers> {
    let mut without_limits = database();
    let unknown = NativeRow::of(&[("edition", Val::Int(5)), ("configured_log_rate_capability", Val::Int(0))]);
    without_limits.push((&["AS configured_log_rate_capability FROM"], vec![unknown]));
    vec![database(), without_limits]
}

fn database() -> Answers {
    let name = || Val::Text("shop".into());
    let id = Val::Int(RECORDED_DATABASE);
    let properties = replace(
        &database_properties::fixture::row(AT),
        &[
            ("database_name", name()),
            ("selected_database", name()),
            ("selected_database_id", id.clone()),
            ("catalog_database_id", id.clone()),
            ("local_role_catalog_id", id.clone()),
            ("native_engine_edition", Val::Int(5)),
        ],
    );
    let data = replace(&storage_io_row(), &[("database_id", id)]);
    let log = replace(&data, &[("file_id", Val::Int(2)), ("native_type", Val::Text("1".into()))]);
    let queue = replace(
        &queues::fixture::row(),
        &[("confirmed_count", Val::Int(2)), ("longest_wait_ms", Val::Int(9_007_199_254_740_993))],
    );
    vec![
        (&["AS property_error_number"], vec![properties]),
        (&["FROM sys.dm_db_log_space_usage"], vec![replace(&space_row(), &[("database_name", name())])]),
        (&["DECLARE @files table"], files("shop", RECORDED_DATABASE)),
        (&["FROM sys.sequences q"], vec![sequence_row()]),
        (&["vfs.num_of_reads AS reads"], vec![data, log]),
        (&[queues::MEMORY], vec![queue.clone()]),
        (&["DECLARE /* culprit */ @pending table"], vec![queue.clone()]),
        (&[queues::COMPILATION], vec![queue]),
        (&[open_transactions::OLDEST], vec![open_transactions::fixture::row()]),
        (&[version_store::SQL], vec![version_store::fixture::row()]),
        (&[persistent::LAYOUT], vec![persistent::fixture::layout(3, 16, 1, 1)]),
        (&["is_accelerated_database_recovery_on AS int) AS adr"], vec![NativeRow::of(&[("adr", Val::Int(1))])]),
        (&[persistent::STATISTICS], vec![persistent::fixture::row()]),
    ]
}

/// What a server and an elastic pool say alike, for each set of columns that their schedulers have.
fn processes() -> impl Iterator<Item = Answers> {
    schedulers::fixture::layouts().into_iter().map(|(columns, scheduler)| -> Answers {
        vec![
            (&["FROM tempdb.sys.dm_db_file_space_usage"], vec![temp_space_row()]),
            (&["DECLARE @clerks TABLE"], vec![memory_clerks::fixture::row()]),
            (&["OBJECT_ID(N'sys.dm_os_schedulers')"], columns),
            (&["FROM sys.dm_os_schedulers OPTION"], vec![scheduler]),
        ]
    })
}

pub(super) fn instances() -> Vec<Answers> {
    let of_a_server = |mut answers: Answers| {
        answers.extend::<Answers>(vec![
            (&[log::TEMPDB_LAYOUT], vec![temp_log_layout_row()]),
            (&["FROM tempdb.sys.dm_db_log_space_usage"], vec![temp_log_row()]),
            (&["AS [columns_present]"], vec![tempdb_metadata_memory::fixture::layout_row()]),
            (&["FROM sys.dm_db_xtp_memory_consumers c"], vec![tempdb_metadata_memory::fixture::row()]),
            (&["DECLARE @groups TABLE"], vec![performance::fixture::instance_row(AT)]),
            (&["AS host_processors"], vec![processors::fixture::row()]),
            (&[compiler::GATEWAY_SQL], vec![compiler::reads::fixture::row()]),
        ]);
        answers
    };
    processes().map(of_a_server).collect()
}

pub(super) fn pools() -> Vec<Answers> {
    let file = replace(
        &storage_io_row(),
        &[
            ("database_id", Val::Int(RECORDED_DATABASE)),
            ("database_name", Val::Text("fixture-db".into())),
            ("database_edition", Val::Text("General Purpose".into())),
        ],
    );
    let of_a_pool = |mut answers: Answers| {
        answers.extend::<Answers>(vec![
            (&["DECLARE @groups TABLE"], performance::fixture::pool_rows(AT)),
            (&["vfs.num_of_reads AS reads"], vec![file.clone()]),
        ]);
        answers
    };
    processes().map(of_a_pool).collect()
}
