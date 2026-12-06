//! Driver execution for PostgreSQL secondary scan signals; SQL and decoders live in Knowledge.
use std::collections::HashMap;

use crate::probe::{Probe, StatementsAccess};
use crate::read::{QueryRead, query, query_one};
use crate::sources;
use culprit_model::catalog::{ConstraintIssue, Setting, TableStorage};
use culprit_model::{Coverage, resources::FileIo};
use culprit_pgwire_host::read::ArrayParameter;
use culprit_postgres_knowledge::maintenance;
use culprit_postgres_knowledge::scan::pressure::ScanPressure as Pressure;
use culprit_postgres_knowledge::scan::{PostgresStatement as QueryStat, PostgresWorkload as Workload, ScanCatalog};
use culprit_postgres_knowledge::statements as pg_statements;

/// Read additional catalog, workload and pressure measurements under their original coverage.
pub async fn collect(
    client: &mut impl QueryRead,
    probe: &Probe,
    catalog: &mut ScanCatalog,
    workload: &mut Option<Workload>,
    settings: &mut Vec<Setting>,
    pressure: &mut Option<Pressure>,
) -> Coverage {
    let mut coverage = Coverage::default();
    if let StatementsAccess::Usable { relation, .. } = &probe.statements
        && let Some(workload) = workload.as_mut()
    {
        coverage.read(
            &sources::QUERY_COSTS,
            attach_costs(client, relation, probe.version_num, &mut workload.queries).await,
        );
        for query in &mut workload.queries {
            if let Some(width) = query.plan.as_ref().and_then(|plan| plan.output_row_bytes()) {
                query.costs.get_or_insert_with(Default::default).row_bytes = Some(width);
            }
        }
    }
    if let Some(by_table) = coverage
        .read(&culprit_postgres_knowledge::PostgresRead::HeapStorage.source(), storage(client, probe.version_num).await)
    {
        for t in &mut catalog.tables {
            if let Some(s) = by_table.get(&(t.schema.clone(), t.name.clone())) {
                t.storage = Some(s.clone());
            }
        }
    }
    if let Some(list) = coverage.read(&sources::CONSTRAINTS, constraints(client).await) {
        catalog.constraints = list;
    }
    for setting in coverage.read(&sources::ADVICE_SETTINGS, advice_settings(client).await).unwrap_or_default() {
        if !settings.iter().any(|current| current.name.eq_ignore_ascii_case(&setting.name)) {
            settings.push(setting);
        }
    }
    let pressure = pressure.get_or_insert_with(Pressure::default);
    if let Some(files) = coverage.read(&sources::FILE_LATENCY, files(client, probe.version_num).await) {
        pressure.base.files = files;
    }
    let replication = culprit_postgres_knowledge::PostgresRead::Replication.source();
    if probe.version_num >= 100_000
        && let Some(acquired) =
            coverage.read(&replication, crate::native::replication::acquire(client, probe.platform).await)
    {
        if acquired.profile_unavailable {
            coverage.not_applicable(
                &replication,
                culprit_model::message!("provider.postgres.coverage.replication_profile_unavailable"),
            );
        } else if !acquired.complete_visibility {
            coverage.partial(&replication, culprit_model::message!("provider.postgres.coverage.replication_hidden"));
        } else {
            coverage.completed(&replication, acquired.snapshot.observations.len());
        }
        pressure.base.replicas = acquired.replicas;
        pressure.native.replication = Some(acquired.snapshot);
    }
    coverage
}

async fn attach_costs(
    client: &mut impl QueryRead,
    relation: &culprit_postgres_knowledge::family::QuotedRelation,
    version_num: u32,
    queries: &mut [QueryStat],
) -> culprit_model::Result<()> {
    let ids: Vec<i64> = queries
        .iter()
        .filter_map(|query| query.native_identity.as_ref())
        .filter_map(|identity| identity.query_id.parse::<i64>().ok())
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    let layout = crate::native::statements::Layout::for_version(version_num);
    let Some(sql) = pg_statements::statement_costs_sql(
        relation,
        version_num,
        layout.toplevel,
        &crate::native::statements::scan_identity_projection(&layout),
        &crate::native::statements::scan_identity_group(&layout),
    ) else {
        return Ok(());
    };
    let rows =
        client.query_array_rows(&sql, ArrayParameter::Signed(ids), culprit_model::limits::MAX_RESULT_ROWS).await?;
    let total_wal = match pg_statements::total_wal_sql(relation, version_num, layout.toplevel) {
        Some(sql) => query_one(client, &sql).await.ok().flatten(),
        None => None,
    };
    pg_statements::attach_cost_rows(queries, &rows, total_wal.as_ref())?;
    Ok(())
}

async fn storage(
    client: &mut impl QueryRead,
    version_num: u32,
) -> culprit_model::Result<HashMap<(String, String), TableStorage>> {
    let sql = maintenance::heap_storage_sql(version_num);
    let mut out: HashMap<(String, String), TableStorage> = query(client, &sql)
        .await?
        .iter()
        .map(|row| maintenance::decode_heap_storage(row).map(maintenance::project_table_storage))
        .collect::<culprit_model::Result<_>>()?;
    // The estimate is a bonus: without it the update footprint still stands.
    let limit = culprit_model::limits::MAX_RESULT_ROWS;
    let sql = maintenance::bloat_sql(u32::try_from(limit + 1).unwrap_or(u32::MAX));
    if let Ok(rows) = query(client, &sql).await
        && rows.len() < limit
    {
        for (key, bloat) in maintenance::bloat_estimates(&rows) {
            if let Some(entry) = out.get_mut(&key) {
                entry.bloat_bytes = Some(bloat);
            }
        }
    }
    Ok(out)
}

async fn constraints(client: &mut impl QueryRead) -> culprit_model::Result<Vec<ConstraintIssue>> {
    use culprit_postgres_knowledge::family::catalog::{DefinitionKind, DefinitionRead, DefinitionText};

    let rows = DefinitionRead::new(DefinitionKind::UnvalidatedChecks, 0, DefinitionText::Withheld, 100_001)
        .acquire(|sql, limit| async move { client.query(&sql, limit).await })
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| culprit_postgres_knowledge::catalog_scan::project_check_constraint(&row.properties))
        .collect())
}

async fn advice_settings(client: &mut impl QueryRead) -> culprit_model::Result<Vec<Setting>> {
    use crate::native::settings::parameter;
    use culprit_postgres_knowledge::settings::cohort::{PostgresSettingRow, project};
    let rows = culprit_postgres_knowledge::settings::ADVICE
        .acquire(1_000, |sql, names, limit| async move { client.query_array_rows(&sql, parameter(names), limit).await })
        .await?;
    rows.into_iter().map(|row| project(row.postgres_setting_fields()).ok_or_else(crate::native::invalid)).collect()
}

async fn files(client: &mut impl QueryRead, version_num: u32) -> culprit_model::Result<Vec<FileIo>> {
    let timing = query_one(client, maintenance::TRACK_IO_TIMING_SQL).await?.is_some_and(|r| r.flag("io"));
    let mut out = Vec::new();
    if version_num >= 160_000 {
        let sql = maintenance::file_io_sql(version_num);
        for row in query(client, &sql).await? {
            if let Some(file) = maintenance::decode_file_io_row(&row, timing) {
                out.push(file);
            }
        }
    } else if let Some(row) = query_one(client, &maintenance::legacy_file_io_sql()).await?
        && let Some(file) = maintenance::decode_legacy_file_io_row(&row, timing)
    {
        out.push(file);
    }
    if let Some(sql) = maintenance::wal_flush_sql(version_num)
        && let Some(row) = query_one(client, &sql).await?
        && let Some(file) = maintenance::decode_wal_flush_row(&row)
    {
        out.push(file);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use culprit_model::waits::SignalScope;
    use culprit_postgres_knowledge::scan::pressure::session_signals;

    // Without stats_reset (PostgreSQL 15+ until the first reset) how long the counts ran is unknown: no rate, but the
    // shares that need no time stay.
    #[test]
    fn sessions_without_a_known_age_have_no_rate() {
        let mut values = crate::native::sessions::tests::values();
        values["stats_reset"] = serde_json::Value::Null;
        let unknown = session_signals(&crate::native::sessions::tests::snapshot(values));
        assert!(unknown.iter().all(|s| s.key != "new-connections"));
        assert!(unknown.iter().any(|s| s.key == "sessions-abandoned"));
        assert!(unknown.iter().all(|s| s.key != "session-length" && s.scope == SignalScope::Cumulative));
        let known =
            session_signals(&crate::native::sessions::tests::snapshot(crate::native::sessions::tests::values()));
        assert_eq!(known[0].value, 9007199254740993u64 as f64 / 86400.0);
    }

    // What the session signals are called and what healthy looks like, word for word.
    #[test]
    fn session_signals_in_english() {
        let said: Vec<(String, Option<String>)> =
            session_signals(&crate::native::sessions::tests::snapshot(crate::native::sessions::tests::values()))
                .into_iter()
                .map(|s| (s.label, s.healthy))
                .collect();
        assert_eq!(said, [("New connections".into(), None), ("Sessions with a lost client connection".into(), None),]);
    }
}

#[cfg(test)]
#[path = "signals/entry_identity_tests.rs"]
mod entry_identity_tests;
