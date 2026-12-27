//! Compile the same held activity projections as the installed bounded routes. Runtime values
//! such as session IDs stay bound parameters and never participate in a declaration.
use super::Admission;
use crate::activity::reads::{IdentityDetail, held, page_server_reads::Availability, query_memory, roster, sql};
use crate::catalog::reads::index_operations;
use crate::replication::reads::native::guarded_sql;
use crate::request_work::progress::reads::sql as progress;
use crate::statement_texts;
use culprit_protocol::CollectionBudget;
use held::{blocking, memory, page_targets as pages, participants, worker_starvation::sql as workers};
use pages::sql::TaskRows;

fn projections(build: impl Fn(IdentityDetail, Availability) -> String) -> Vec<String> {
    [
        (IdentityDetail::Endpoint, Availability::NotApplicable),
        (IdentityDetail::AzureDatabase, Availability::NotApplicable),
        (IdentityDetail::AzureDatabase, Availability::Available),
        (IdentityDetail::AzureDatabase, Availability::Unavailable),
        (IdentityDetail::AzureDatabase, Availability::Unknown),
    ]
    .into_iter()
    .map(|(identity, availability)| build(identity, availability))
    .collect()
}

pub(crate) fn census(admission: Admission) -> Vec<String> {
    every_session(page_servers(admission))
}

pub(crate) fn instance_census() -> Vec<String> {
    every_session(&[Availability::NotApplicable])
}

/// First who is there, and then what those are doing that matter most.
fn every_session(page_servers: &[Availability]) -> Vec<String> {
    let mut statements = vec![roster::query(Some(IdentityDetail::Endpoint))];
    statements.extend(chosen_sessions(request_fields(page_servers).chain([SQL_SERVER_2012])));
    statements.push(query_memory::query());
    statements
}

fn chosen_sessions(fields: impl Iterator<Item = sql::RequestFields>) -> impl Iterator<Item = String> {
    fields.map(|fields| sql::chosen_sessions(IdentityDetail::Endpoint, fields))
}

/// Only an instance shows the output of its other sessions and its schema locks.
pub(crate) fn blocking(admission: Admission) -> Vec<String> {
    let mut statements = vec![roster::query(None)];
    statements.extend(chosen_sessions(request_fields(page_servers(admission))));
    statements.extend(
        request_fields(&[Availability::NotApplicable])
            .map(|fields| blocking::output_context::statement(IdentityDetail::Endpoint, fields)),
    );
    statements.extend([
        blocking::metadata_locks::sql::query(),
        blocking::metadata_locks::sql::settled(),
        crate::resources::reads::sql::DATABASE.latest(),
        crate::resources::instance::pressure::instance_pressure_sql(),
        participants::participants_sql(),
        statement_texts::client_query(),
        statement_texts::query(),
    ]);
    statements
}

fn load_and_final_proof(detail: crate::local_source::Detail) -> [String; 3] {
    [
        crate::resources::reads::sql::DATABASE.latest(),
        crate::resources::instance::pressure::instance_pressure_sql(),
        crate::local_source::instance_batch::proof(detail),
    ]
}

pub(crate) fn blocking_statements() -> Vec<String> {
    let mut statements = Vec::from(load_and_final_proof(crate::local_source::Detail::Authority));
    statements.push(statement_texts::client_query());
    statements
}

pub(crate) fn current_work() -> Vec<String> {
    vec![
        held::current_request_work::point_sql(),
        participants::payloads::query(participants::payloads::Kind::CurrentRequest),
    ]
}

pub(crate) fn execution_profile(budget: &CollectionBudget) -> Vec<String> {
    let mut statements = projections(workers::of_request);
    let limit = held::current_execution_profile::profile_limit(budget);
    statements.extend([
        held::current_request_work::point_sql(),
        crate::plan_capture::layout::Detail::ThreadProfiles.query(),
        participants::payloads::query(participants::payloads::Kind::CurrentExecutionInputs),
        progress::profiles_for(progress::ProfileProjection::Threads { limit }),
        crate::plan_cache::reads::relational_inputs::sql::VERIFY.to_owned(),
    ]);
    statements
}

/// The replica that is behind, looked at twice with what its redo waits for.
pub(crate) fn recovery() -> Vec<String> {
    vec![
        participants::selected_sql(),
        guarded_sql(crate::replication::LAYOUT),
        guarded_sql(&crate::replication::availability_sql_for_scope(super::snapshot::ALL_AVAILABILITY_COLUMNS, true)),
        held::readable_secondary_recovery::redo::SQL.to_owned(),
    ]
}

/// What a server that owns the read can say about reads from page servers. Only Azure SQL Database has them.
fn page_servers(admission: Admission) -> &'static [Availability] {
    match admission {
        Admission::EndpointOrAzure(_) => {
            &[Availability::NotApplicable, Availability::Available, Availability::Unavailable, Availability::Unknown]
        }
        _ => &[Availability::NotApplicable],
    }
}

fn request_fields(page_servers: &[Availability]) -> impl Iterator<Item = sql::RequestFields> + '_ {
    page_servers.iter().map(|&page_server_reads| sql::RequestFields { page_server_reads, statement_names: true })
}

/// It lacks the names that Query Store gives a running statement. No other read of the requests admits it.
const SQL_SERVER_2012: sql::RequestFields =
    sql::RequestFields { page_server_reads: Availability::NotApplicable, statement_names: false };

pub(crate) fn compiler(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, pages::sql::focused_observation);
    statements.push(crate::request_work::compiler::GATEWAY_SQL.to_owned());
    statements.push(statement_texts::query());
    statements
}

pub(crate) fn request_memory() -> Vec<String> {
    let [database, instances @ ..] = memory::fields::Layout::declared_layouts();
    let mut statements = Vec::new();
    for described in [memory::sql::Described::Everybody, memory::sql::Described::Chosen] {
        let of = |layout, identity, fields| memory::sql::observation(layout, identity, fields, described);
        statements.extend(projections(|identity, fields| of(&database, identity, fields)));
        let instances = instances.iter();
        statements.extend(instances.map(|layout| of(layout, IdentityDetail::Endpoint, Availability::NotApplicable)));
    }
    statements.extend([
        memory::sql::reservations(),
        memory::fields::inventory_sql(false, false),
        memory::fields::inventory_sql(true, false),
        memory::fields::inventory_sql(true, true),
        statement_texts::query(),
    ]);
    statements
}

pub(crate) fn task_space() -> Vec<String> {
    let mut statements = projections(held::tempdb::sql::observation);
    statements.push(statement_texts::query());
    statements.push(participants::participants_sql());
    statements
}

pub(crate) fn worker_starvation() -> Vec<String> {
    let mut statements = projections(workers::answer);
    statements.extend(load_and_final_proof(crate::local_source::Detail::Activity));
    statements.push(statement_texts::client_query());
    statements.push(statement_texts::query());
    statements
}

/// Azure SQL Database is asked for the request in the plain form too. The proof around the read names the database.
fn page_requests(admission: Admission, build: fn(IdentityDetail, Availability) -> String) -> Vec<String> {
    page_servers(admission).iter().map(|&availability| build(IdentityDetail::Endpoint, availability)).collect()
}

/// The pages of the waits it found, looked at twice around their statements and index counters.
fn mapped_pages(admission: Admission, pages: usize) -> Vec<String> {
    let mut statements =
        vec![pages::sql::headers(), statement_texts::query(), index_operations::Layout::inventory_sql()];
    let [current, _] = index_operations::Layout::declared_layouts();
    statements.extend((1..=pages).map(|count| index_operations::targeted::query(&current, count)));
    if matches!(admission, Admission::EndpointOrAzure(_)) {
        statements.push(crate::resources::reads::sql::DATABASE.latest());
    }
    statements
}

/// A regular read of the waits of everybody.
fn regular(identity: IdentityDetail, availability: Availability) -> String {
    pages::sql::observation(identity, availability, TaskRows::Documented)
}

/// Each wait it found is checked again, with its task when the server shows tasks.
fn found_waits() -> [String; 2] {
    [participants::participants_sql(), pages::participants::participants_sql()]
}

pub(crate) fn waiting_pages(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, regular);
    statements.extend(found_waits());
    statements.extend(mapped_pages(admission, pages::MAX_PAGES));
    statements
}

/// The tasks of known requests. If SQL Server refuses them, the requests are asked for alone.
pub(crate) fn waiting_tasks(admission: Admission) -> Vec<String> {
    let mut statements =
        page_requests(admission, |identity, fields| pages::sql::observation(identity, fields, TaskRows::Asked));
    statements.extend(page_requests(admission, |identity, fields| {
        pages::sql::observation(identity, fields, TaskRows::Refused)
    }));
    statements.extend(found_waits());
    statements.extend(mapped_pages(admission, pages::MAX_PAGES));
    statements
}

pub(crate) fn focused_page(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, pages::sql::focused_observation);
    statements.push(participants::participants_sql());
    statements.extend(mapped_pages(admission, 1));
    statements
}

pub(crate) fn page_holders(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, pages::holders::sql::point);
    statements.push(pages::participants::participants_sql());
    statements.extend(mapped_pages(admission, 1));
    statements
}

pub(crate) fn page_writers(admission: Admission) -> Vec<String> {
    let mut statements = focused_page(admission);
    statements.extend(page_requests(admission, |_, availability| pages::writers::sql::requests(true, availability)));
    statements.push(pages::writers::sql::requests(false, Availability::NotApplicable));
    statements.push(pages::writers::sql::payloads());
    statements
}

fn tempdb_pages() -> [String; 3] {
    [pages::shared_tempdb::metadata_sql(), pages::sql::shared_tempdb_headers(), statement_texts::query()]
}

pub(crate) fn waiting_tempdb_pages(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, regular);
    statements.extend(found_waits());
    statements.extend(tempdb_pages());
    statements
}

pub(crate) fn focused_tempdb_page(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, pages::sql::focused_observation);
    statements.push(participants::participants_sql());
    statements.extend(tempdb_pages());
    statements
}
