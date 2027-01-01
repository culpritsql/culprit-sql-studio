//! The text of each page, for every role, permission and extension state that a server can have.
use super::{PageRead, native, relation_list};
use crate::{
    family::catalog::withheld_sql,
    instance::{self, Metadata, StatementCatalog},
    memory,
    reads::{
        asked_server::DATABASE_OID,
        page::{Asked, Form, NamesItsServer, Page},
    },
    replication::ReplayPauseAccess,
    statements::{declared_condition, query, shipped_catalog, survey_sql},
};
use culprit_check_kit::statement_changes::listed_within;
use culprit_model::{DatabaseIdentity, Result, releases::Releases};
use culprit_protocol::CollectionBudget;

pub(in crate::reads) fn statements(read: PageRead, budget: &CollectionBudget, version: u32) -> Result<Vec<String>> {
    let page = read.page();
    let mut statements = vec![instance::metadata_sql(page.catalogs)];
    if names_instance(page, super::can_be_approved_on(read), version) {
        statements.push(instance::instance_sql(version)?);
    }
    let mut add = |sql| {
        if !statements.contains(&sql) {
            statements.push(sql);
        }
    };
    let limit = super::row_limit(page, budget) + 1;
    let servers = || (page.servers)(metadata(version));
    match &page.form {
        Form::Once(once) => {
            for (server, memory) in servers() {
                let profile = &culprit_postgres_portable::PROFILE;
                add((once.sql)(&Asked { server: &server, budget, memory, profile, limit })?);
            }
        }
        Form::StatementCounters => {
            let bytes = budget.max_sql_bytes as usize;
            let of = |server: &Metadata, chosen: Option<&str>, limit| {
                query(server, false, chosen, limit, bytes, &culprit_postgres_portable::PROFILE)
            };
            for (server, _) in servers() {
                add(of(&server, None, limit)?);
            }
            let listed = listed_within(budget);
            add(survey_sql(&metadata(version), listed, &culprit_postgres_portable::PROFILE)?);
            for (server, _) in servers() {
                add(of(&server, Some(&declared_condition(&server)?), listed as usize)?);
            }
        }
        Form::Relations(kind, _) => {
            relation_list::declared(*kind, version, super::list_limits(budget)).into_iter().for_each(&mut add);
        }
        Form::Sequences => {
            native::sequences::statements(version, super::list_limits(budget).rows).into_iter().for_each(&mut add);
        }
    }
    if matches!(page.names_its_server, NamesItsServer::IsItself) && memory::supported(version) {
        add(memory::access_sql());
    }
    if read.declared().rights.iter().any(|right| right.every_row.is_some()) {
        add(withheld_sql());
    }
    Ok(statements)
}

/// Whether the read asks which server it is on. Some do it only on a release that an approval can cover.
pub(super) fn names_instance(page: &Page, can_be_approved_on: Option<Releases>, version: u32) -> bool {
    let counters = StatementCatalog { max_entries: Some(1), ..shipped_catalog(version) };
    let server = Metadata { statements: Some(counters), ..metadata(version) };
    matches!(page.names_its_server, NamesItsServer::IsItself)
        || super::names_its_server(page, &server)
        || can_be_approved_on.is_some_and(|releases| releases.covers(&[version / 10_000]))
}

fn metadata(version: u32) -> Metadata {
    Metadata {
        database: DatabaseIdentity::server(crate::ID, "database", "localhost", 5432, None),
        database_oid: DATABASE_OID,
        version,
        started_at: "2000-01-01T00:00:00Z".into(),
        at: "2000-01-01T00:00:00Z".into(),
        block_bytes: 8192,
        full_visibility: true,
        counter_member_access: true,
        standby: false,
        replay_pause_access: ReplayPauseAccess { requested: true, state: true },
        statements: Some(shipped_catalog(version)),
    }
}
