//! The text of each page, for every role, permission and extension state that a server can have.
use super::{Recipe, native, rows};
use crate::{
    family::catalog::statistics_visibility_sql,
    instance::{self, Metadata, MetadataCatalogs, StatementCatalog},
    memory::{self, Access},
    reads::recipes::{Registration, Route, statements::DATABASE_OID},
    replication::ReplayPauseAccess,
    statements::{guarded_catalog, query, survey_sql},
};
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
    let limit = read.limit.max_snapshot_rows as usize + 1;
    for (server, access) in servers(page, version) {
        let sql = rows::query(page, &server, &read.limit, access, &culprit_postgres_portable::PROFILE, limit)?;
        if !statements.contains(&sql) {
            statements.push(sql);
        }
    }
    match page {
        Recipe::Statements => {
            // The amounts in the condition come from the survey.
            let (server, listed, profile) =
                (metadata(version), read.limit.max_snapshot_rows, &culprit_postgres_portable::PROFILE);
            statements.push(survey_sql(&server, listed, profile)?);
            let condition = "(s.calls::float8>0::float8)";
            statements.push(query(
                &server,
                false,
                Some(condition),
                listed as usize,
                read.limit.max_sql_bytes as usize,
                profile,
            )?);
        }
        Recipe::InstanceOperational if memory::supported(version) => statements.push(memory::access_sql()),
        Recipe::Catalog(native::catalog::Kind::Statistics) => statements.push(statistics_visibility_sql()),
        _ => {}
    }
    Ok(statements)
}

/// A release that the safety policy covers also names its instance around the reads that a profile can admit.
fn names_instance(page: Recipe, version: u32) -> bool {
    matches!(page, Recipe::Replication | Recipe::InstanceOperational)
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
        statements: Some(guarded_catalog(version)),
    }
}

/// One server for each text that the page can take.
fn servers(page: Recipe, version: u32) -> Vec<(Metadata, Access)> {
    let server = metadata(version);
    let standby = Metadata { standby: true, ..server.clone() };
    match page {
        Recipe::Operational => {
            let restricted = Metadata { counter_member_access: false, ..server.clone() };
            vec![(server, Access::Unsupported), (restricted, Access::Unsupported)]
        }
        Recipe::InstanceOperational => {
            let older = StatementCatalog { info: false, ..guarded_catalog(version) };
            let older = Metadata { statements: Some(older), ..server.clone() };
            [server, older]
                .into_iter()
                .flat_map(|server| [Access::Available, Access::Restricted].map(|access| (server.clone(), access)))
                .collect()
        }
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
