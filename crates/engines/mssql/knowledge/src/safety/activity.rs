//! Compile the same held activity projections as the installed bounded routes. Runtime values
//! such as session IDs stay bound parameters and never participate in a declaration.
use super::Admission;
use crate::activity::QueryPolicy;
use crate::activity::reads::{IdentityDetail, held, page_server_reads::Availability, sql};
use crate::catalog::reads::index_operations;
use crate::request_work::progress::reads::sql as progress;
use culprit_protocol::CollectionBudget;
use held::{blocking, memory, page_targets as pages, participants, worker_starvation::sql as workers};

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

fn details(policy: QueryPolicy) -> [String; 2] {
    [sql::details(false, policy), sql::details(true, policy)]
}

pub(super) fn census() -> Vec<String> {
    let mut statements = projections(sql::metadata);
    statements.extend(projections(|identity, fields| sql::census_query(identity, fields, true)));
    statements.push(sql::census_query(IdentityDetail::Endpoint, Availability::NotApplicable, false));
    statements.extend(details(QueryPolicy::Activity));
    statements.push(participants::participants_sql());
    statements
}

pub(super) fn blocking() -> Vec<String> {
    let mut statements = projections(blocking::output_context::statement);
    statements.extend(projections(sql::metadata));
    statements.push(blocking::metadata_locks::sql::query());
    statements.push(participants::participants_sql());
    statements.push(sql::details(false, QueryPolicy::Activity));
    statements
}

pub(super) fn current_work() -> Vec<String> {
    vec![
        held::current_request_work::point_sql(),
        participants::payloads::query(participants::payloads::Kind::CurrentRequest),
    ]
}

pub(super) fn execution_profile(budget: &CollectionBudget) -> Vec<String> {
    let mut statements =
        projections(|identity, fields| workers::observation_for(identity, fields, workers::WorkerSelection::Request));
    let limit = held::current_execution_profile::profile_limit(budget);
    statements.extend([
        held::current_request_work::point_sql(),
        crate::plan_capture::layout::Detail::ThreadProfiles.query(),
        participants::payloads::query(participants::payloads::Kind::CurrentExecutionInputs),
        progress::profiles_for(progress::ProfileProjection::Threads { limit }),
    ]);
    statements
}

pub(super) fn recovery() -> Vec<String> {
    vec![participants::selected_sql(), held::readable_secondary_recovery::redo::SQL.to_owned()]
}

/// Azure SQL Database is asked for the request in the plain form too. The proof around it names the database.
pub(crate) fn compiler(admission: Admission) -> Vec<String> {
    let page_servers: &[Availability] = match admission {
        Admission::Endpoint(_) => &[Availability::NotApplicable],
        Admission::EndpointOrAzure(_) => {
            &[Availability::NotApplicable, Availability::Available, Availability::Unavailable, Availability::Unknown]
        }
    };
    let mut statements: Vec<_> = page_servers
        .iter()
        .map(|&availability| pages::sql::focused_observation(IdentityDetail::Endpoint, availability))
        .collect();
    statements.push(crate::request_work::compiler::GATEWAY_SQL.to_owned());
    statements.push(sql::details(false, QueryPolicy::Activity));
    statements
}

pub(super) fn request_memory() -> Vec<String> {
    let mut statements = vec![
        memory::fields::inventory_sql(false, false),
        memory::fields::inventory_sql(true, false),
        memory::fields::inventory_sql(true, true),
    ];
    for layout in memory::fields::Layout::declared_layouts() {
        statements.extend(projections(|identity, fields| memory::sql::observation(&layout, identity, fields)));
    }
    statements.push(sql::details(false, QueryPolicy::MemoryDiagnostic));
    statements.push(participants::participants_sql());
    statements
}

pub(super) fn task_space() -> Vec<String> {
    let mut statements = projections(held::tempdb::sql::observation);
    statements.push(sql::details(false, QueryPolicy::SerialMetadata));
    statements.push(participants::participants_sql());
    statements
}

pub(super) fn worker_starvation() -> Vec<String> {
    let mut statements = projections(workers::observation);
    statements.push(sql::details(false, QueryPolicy::SerialMetadata));
    statements.push(participants::participants_sql());
    statements
}

pub(super) fn page_headers() -> Vec<String> {
    let mut statements =
        vec![pages::sql::headers(), pages::participants::participants_sql(), index_operations::Layout::inventory_sql()];
    for layout in index_operations::Layout::declared_layouts() {
        statements.push(index_operations::targeted::query(&layout, 1));
    }
    statements
}

pub(super) fn shared_headers() -> Vec<String> {
    vec![
        pages::shared_tempdb::metadata_sql(),
        pages::sql::shared_tempdb_headers(),
        pages::sql::headers_with_shared_tempdb(),
    ]
}

pub(super) fn focused_pages() -> Vec<String> {
    projections(pages::sql::focused_observation)
}

pub(super) fn waiting_tasks() -> Vec<String> {
    let mut statements = projections(pages::sql::observation);
    statements.push(sql::details(false, QueryPolicy::SerialMetadata));
    statements
}

pub(super) fn page_holders() -> Vec<String> {
    let mut statements = projections(pages::holders::sql::point);
    statements.push(sql::details(false, QueryPolicy::SerialMetadata));
    statements
}

pub(super) fn page_writers() -> Vec<String> {
    let mut statements = projections(|_, fields| pages::writers::sql::requests(true, fields));
    statements.push(pages::writers::sql::requests(false, Availability::NotApplicable));
    statements.push(pages::writers::sql::payloads());
    statements
}
