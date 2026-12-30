//! Compile the same held activity projections as the installed bounded routes. Runtime values
//! such as session IDs stay bound parameters and never participate in a declaration.
use super::Admission;
use crate::activity::reads::{IdentityDetail, held, page_server_reads::Availability, query_memory, roster, sql};
use crate::statement_texts;
use held::{blocking, memory, participants};

pub(crate) fn projections(build: impl Fn(IdentityDetail, Availability) -> String) -> Vec<String> {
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

pub(crate) fn load_and_final_proof(detail: crate::local_source::Detail) -> [String; 3] {
    [
        crate::resources::reads::sql::DATABASE.latest(),
        crate::resources::instance::pressure::instance_pressure_sql(),
        crate::local_source::instance_batch::proof(detail),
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

/// Azure SQL Database is asked for the request in the plain form too. The proof around the read names the database.
pub(crate) fn page_requests(admission: Admission, build: fn(IdentityDetail, Availability) -> String) -> Vec<String> {
    page_servers(admission).iter().map(|&availability| build(IdentityDetail::Endpoint, availability)).collect()
}
