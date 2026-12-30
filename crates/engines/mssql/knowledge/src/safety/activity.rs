//! Compile the same held activity projections as the installed bounded routes. Runtime values
//! such as session IDs stay bound parameters and never participate in a declaration.
use super::Admission;
use crate::activity::reads::{IdentityDetail, held, page_server_reads::Availability, roster, sql};
use crate::{request_work::lock_proof, statement_texts};
use held::{blocking, participants};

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

/// What those sessions do that a poll or a follow-up chose.
pub(crate) fn chosen_sessions(admission: Admission) -> Vec<String> {
    page_requests(admission, |identity, reads| sql::chosen_sessions(identity, request_fields(reads)))
}

/// Only an instance shows the output of its other sessions and its schema locks.
pub(crate) fn blocking(admission: Admission) -> Vec<String> {
    let mut statements = vec![roster::query(None)];
    statements.extend(chosen_sessions(admission));
    statements.extend([
        blocking::output_context::statement(IdentityDetail::Endpoint, request_fields(Availability::NotApplicable)),
        blocking::metadata_locks::sql::query(),
        blocking::metadata_locks::sql::settled(),
        crate::resources::reads::sql::DATABASE.latest(),
        crate::resources::instance::pressure::instance_pressure_sql(),
        participants::participants_sql(),
        statement_texts::client_query(),
        statement_texts::query(),
        lock_proof::sql::query(),
        blocking::locked_objects::query(),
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

const fn request_fields(page_server_reads: Availability) -> sql::RequestFields {
    sql::RequestFields { page_server_reads, statement_names: true }
}

/// Azure SQL Database is asked for the request in the plain form too. The proof around the read names the database.
pub(crate) fn page_requests(admission: Admission, build: fn(IdentityDetail, Availability) -> String) -> Vec<String> {
    page_servers(admission).iter().map(|&availability| build(IdentityDetail::Endpoint, availability)).collect()
}
