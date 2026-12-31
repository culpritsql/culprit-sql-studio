//! The text of each page, for every role, permission and extension state that a server can have.
use super::{Recipe, native, relation_list, rows};
use crate::{
    family::catalog::withheld_sql,
    instance::{self, Metadata, MetadataCatalogs, StatementCatalog},
    memory::{self, Access},
    reads::recipes::{Registration, Route, statements::DATABASE_OID},
    replication::ReplayPauseAccess,
    statements::{declared_condition, query, shipped_catalog, survey_sql},
};
use culprit_check_kit::statement_changes::listed_within;
use culprit_model::{DatabaseIdentity, Result};

/// What a page has to know about its server before it can read.
pub(super) fn catalogs(page: Recipe) -> MetadataCatalogs {
    match page {
        Recipe::Replication => MetadataCatalogs::Activity,
        Recipe::Operational => MetadataCatalogs::Operational,
        _ => MetadataCatalogs::Statements,
    }
}

pub(in crate::reads) fn statements(read: &Registration, version: u32) -> Result<Vec<String>> {
    let Route::Snapshot(page) = read.route else { return Err(native::invalid()) };
    let mut statements = vec![instance::metadata_sql(catalogs(page))];
    if names_instance(page, version) {
        statements.push(instance::instance_sql(version)?);
    }
    if let Some(kind) = super::listed(page) {
        statements.extend(relation_list::declared(kind, version, super::list_limits(&read.limit)));
        return Ok(statements);
    }
    if page == Recipe::Sequences {
        statements.extend(native::sequences::statements(version, super::list_limits(&read.limit).rows));
        statements.push(withheld_sql());
        return Ok(statements);
    }
    let limit = super::row_limit(page, &read.limit) + 1;
    for (server, access) in servers(page, version) {
        let sql = rows::query(page, &server, &read.limit, access, &culprit_postgres_portable::PROFILE, limit)?;
        if !statements.contains(&sql) {
            statements.push(sql);
        }
    }
    match page {
        Recipe::Statements => {
            let (listed, profile) = (listed_within(&read.limit), &culprit_postgres_portable::PROFILE);
            statements.push(survey_sql(&metadata(version), listed, profile)?);
            for (server, _) in servers(page, version) {
                let chosen = declared_condition(&server)?;
                let bytes = read.limit.max_sql_bytes as usize;
                let sql = query(&server, false, Some(&chosen), listed as usize, bytes, profile)?;
                if !statements.contains(&sql) {
                    statements.push(sql);
                }
            }
        }
        Recipe::InstanceOperational if memory::supported(version) => statements.push(memory::access_sql()),
        _ if !super::needs_of(page).is_empty() => statements.push(withheld_sql()),
        _ => {}
    }
    Ok(statements)
}

/// Whether the read asks which server it is on. Some do it only on a release that the safety policy covers.
fn names_instance(page: Recipe, version: u32) -> bool {
    let counters = StatementCatalog { max_entries: Some(1), ..shipped_catalog(version) };
    page == Recipe::InstanceOperational
        || super::names_its_server(page, &Metadata { statements: Some(counters), ..metadata(version) })
        || super::measured_with(page)
            .is_some_and(|page| Route::Snapshot(page).declared().approved.contains(&(version / 10_000)))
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

/// One server for each text that the page can take.
fn servers(page: Recipe, version: u32) -> Vec<(Metadata, Access)> {
    let server = metadata(version);
    let standby = Metadata { standby: true, ..server.clone() };
    // An upgraded server can still have a version of the extension that doesn't tell of its resets.
    let older = StatementCatalog { info: false, ..shipped_catalog(version) };
    let older = Metadata { statements: Some(older), ..server.clone() };
    match page {
        Recipe::Statements => vec![(server, Access::Unsupported), (older, Access::Unsupported)],
        Recipe::Operational => {
            let restricted = Metadata { counter_member_access: false, ..server.clone() };
            vec![(server, Access::Unsupported), (restricted, Access::Unsupported)]
        }
        Recipe::InstanceOperational => [server, older]
            .into_iter()
            .flat_map(|server| [Access::Available, Access::Restricted].map(|access| (server.clone(), access)))
            .collect(),
        Recipe::Replication => ReplayPauseAccess::ALL
            .into_iter()
            .map(|replay_pause_access| Metadata { replay_pause_access, ..standby.clone() })
            .chain([server])
            .map(|server| (server, Access::Unsupported))
            .collect(),
        Recipe::Cleanup => vec![(server, Access::Unsupported), (standby, Access::Unsupported)],
        _ => vec![(server, Access::Unsupported)],
    }
}
