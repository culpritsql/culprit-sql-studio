//! The statements of each read, in the order of their first use. Bound values never enter their text. Only the poll sends the name
//! of its database in the place of a `?`, see `activity::of_database`.
use super::{Flavor, Server};
use crate::{
    activity as sessions,
    conflict_losers::ConflictTrace,
    galera as cluster,
    grants::SHOW_GRANTS_SQL,
    group_replication as group,
    innodb_transactions::{gaps, lists::InnodbLists},
    instance, jobs as scheduler,
    lock_capture::{self, RowLockList, SelectedLockFamily},
    metadata_locks as tickets,
    native_failures::error_log as log,
    operations::{GROUP_LAYOUT, GroupKind, GroupLayout},
    read_request::ReadDeclaration,
    reads::{
        Availability, AvailabilityRule, ServerFeatures,
        acquire::deadlocks as history,
        capture::blocking as locks,
        member_expression,
        native::{self, activity::client_waits},
    },
    replica_writers as writers, request_work, session_memory as memory, thread_pool as pool, workload,
};
use culprit_model::Result;

type Statements = Result<Vec<String>>;

impl Server<'_> {
    pub(crate) fn started(&self) -> String {
        instance::process_started_sql(self.flavor)
    }

    /// Which server it is, beside its start.
    pub(crate) fn started_member(&self) -> String {
        instance::started_member_sql(self.flavor, self.member())
    }

    pub(crate) fn member(&self) -> &'static str {
        member_expression(self.flavor, self.version)
    }

    /// A MariaDB release without a server UID has no statement that names the instance.
    pub(crate) fn configuration(&self) -> Option<String> {
        instance::configuration_query(self.flavor, self.version).map(Into::into)
    }
}

fn rows_and_sentinel(read: &ReadDeclaration) -> Result<u32> {
    read.budget().max_snapshot_rows.checked_add(1).ok_or_else(crate::invalid)
}

/// The member is unknown while the Performance Schema is off, because its clock is missing.
fn instrumented_context(server: Server<'_>) -> Vec<String> {
    vec![
        instance::connection_context_sql(),
        server.started_member(),
        SHOW_GRANTS_SQL.into(),
        sessions::consumers_query(false).into(),
    ]
}

pub(super) fn activity(read: &ReadDeclaration, server: Server<'_>) -> Statements {
    let mut statements = instrumented_context(server);
    let rows = rows_and_sentinel(read)?;
    // Without the right PROCESS the server refuses its list of transactions, and the poll goes on without it.
    statements.extend(
        [true, false]
            .map(|transactions| sessions::instrumented_query(server.flavor, server.version, rows, transactions)),
    );
    if gaps::can_ask_threads(server.flavor, server.version) {
        statements.push(gaps::waiting_threads_query(native::activity::ASKED_AGAIN));
    }
    statements.push(lock_capture::table_queues::sql(server.flavor, server.version));
    let list = RowLockList::of(server.flavor, server.version);
    statements.push(list.queues_sql(server.flavor, list.rounds()[0]));
    if list == RowLockList::InnoDb {
        statements.push(lock_capture::LATEST_INNODB_STATUS_SQL.into());
    }
    statements.extend([true, false].map(|applications| client_waits::query(server.flavor, applications)));
    Ok(statements)
}

pub(super) fn metadata_locks(read: &ReadDeclaration, server: Server<'_>) -> Statements {
    let mut statements = who_blocks_whom(read, server)?;
    statements.push(tickets::ticket_query(locks::ticket_limit(&read.budget())));
    Ok(statements)
}

pub(super) fn blocking(read: &ReadDeclaration, server: Server<'_>) -> Statements {
    let mut statements = who_blocks_whom(read, server)?;
    if RowLockList::of(server.flavor, server.version) == RowLockList::InnoDb {
        statements.push(lock_capture::LATEST_INNODB_STATUS_SQL.into());
    }
    Ok(statements)
}

fn who_blocks_whom(read: &ReadDeclaration, server: Server<'_>) -> Statements {
    let participants = read.budget().max_snapshot_rows;
    let edges = locks::edge_limit(participants) + 1;
    let mut statements = instrumented_context(server);
    statements.push(sessions::selected_request_query(server.flavor, native::activity::payload::COLUMNS, 2));
    statements.push(lock_capture::METADATA_INSTRUMENT_SQL.into());
    for family in [SelectedLockFamily::Data, SelectedLockFamily::Metadata { waiters: participants as usize }] {
        statements.push(lock_capture::selected_lock_query(server.flavor, server.version, family, edges)?);
    }
    let participants = participants as usize;
    let lists = InnodbLists::of(server.flavor, server.version);
    statements.push(sessions::selected_participants_query(participants, participants + 1, lists)?);
    statements.push(native::activity::payload::texts_query(participants)?);
    statements.push(native::locks::prepared::list_sql(server.flavor).into());
    statements.push(crate::application_locks::in_front_query(participants)?);
    Ok(statements)
}

pub(super) fn deadlocks(_: &ReadDeclaration, _: Server<'_>) -> Statements {
    Ok(vec![
        instance::connection_context_sql(),
        SHOW_GRANTS_SQL.into(),
        history::LATEST_SQL.into(),
        lock_capture::printed_time_sql(),
    ])
}

pub(super) fn current_request(_: &ReadDeclaration, server: Server<'_>) -> Statements {
    let mut statements = vec![instance::connection_context_sql()];
    statements.extend(server.configuration());
    statements.extend([
        server.started(),
        sessions::consumers_query(true).into(),
        request_work::statement_query(server.flavor),
        request_work::stage_query(server.flavor, server.version),
    ]);
    Ok(statements)
}

pub(super) fn runtime_distributions(_: &ReadDeclaration, server: Server<'_>) -> Statements {
    let mut statements = vec![
        instance::connection_context_sql(),
        workload::DIGEST_COLUMNS_QUERY.into(),
        workload::summary_query(&workload::known_digest_columns(), workload::MAX_DIGESTS)?,
    ];
    let server = ServerFeatures { flavor: server.flavor, version: server.version, performance_schema: true };
    if AvailabilityRule::StatementHistogram.available(server) == Availability::Available {
        statements.push(workload::histogram_template(workload::MAX_DIGESTS, workload::MAX_TOTAL_BINS));
    }
    Ok(statements)
}

pub(super) fn jobs(_: &ReadDeclaration, server: Server<'_>) -> Statements {
    Ok(vec![
        instance::connection_context_sql(),
        scheduler::configuration_query(server.flavor),
        SHOW_GRANTS_SQL.into(),
        server.started(),
        scheduler::layout_query(),
        scheduler::events_query(server.flavor),
    ])
}

fn instance_context(configuration: &str, flavor: Flavor) -> Vec<String> {
    vec![instance::PLATFORM_SQL.into(), configuration.into(), instance::process_started_sql(flavor)]
}

pub(super) fn error_log(_: &ReadDeclaration, _: Server<'_>) -> Statements {
    let mut statements = instance_context(log::CONTEXT_SQL, Flavor::Mysql);
    statements.push(log::query());
    Ok(statements)
}

pub(super) fn member_log(_: &ReadDeclaration, _: Server<'_>) -> Statements {
    let mut statements = instance_context(log::CONTEXT_SQL, Flavor::Mysql);
    statements.push(crate::member_log::query());
    Ok(statements)
}

pub(super) fn conflict_losers(_: &ReadDeclaration, server: Server<'_>) -> Statements {
    let mut statements = vec![instance::PLATFORM_SQL.to_owned()];
    // Without one the read ends there.
    statements.extend(server.configuration());
    statements.extend([server.started(), ConflictTrace::of(server.flavor).query().into()]);
    Ok(statements)
}

pub(super) fn replica_writers(_: &ReadDeclaration, server: Server<'_>) -> Statements {
    Ok(vec![
        instance::connection_context_sql(),
        server.started_member(),
        SHOW_GRANTS_SQL.into(),
        writers::LOGINS_SQL.into(),
        writers::WHO_MAY_WRITE_SQL.into(),
    ])
}

pub(super) fn session_memory(_: &ReadDeclaration, _: Server<'_>) -> Statements {
    let mut statements = instance_context(memory::SERVER_UUID_SQL, Flavor::Mysql);
    statements.extend([memory::CONSUMERS_SQL.into(), memory::thread_query(), memory::EVENT_QUERY.into()]);
    Ok(statements)
}

pub(super) fn group_replication(_: &ReadDeclaration, _: Server<'_>) -> Statements {
    let mut statements = instance_context(group::CONTEXT_SQL, Flavor::Mysql);
    statements.push(GROUP_LAYOUT.into());
    let layout = GroupLayout::from_columns(GroupLayout::known())?;
    statements.extend(GroupKind::ALL.map(|kind| layout.query(kind)));
    Ok(statements)
}

pub(super) fn galera(_: &ReadDeclaration, _: Server<'_>) -> Statements {
    let mut statements = instance_context(cluster::CONTEXT_SQL, Flavor::Mariadb);
    statements.push(cluster::GaleraRead::Selected.query());
    Ok(statements)
}

pub(super) fn thread_pool(_: &ReadDeclaration, _: Server<'_>) -> Statements {
    let mut statements = instance_context(pool::CONFIGURATION_QUERY, Flavor::Mariadb);
    statements.push(pool::GROUPS_QUERY.into());
    statements.extend([true, false].map(pool::sessions::query));
    Ok(statements)
}
