//! Driver execution for PostgreSQL secondary scan signals; SQL and decoders live in Knowledge.
use std::collections::HashMap;

use crate::connection_outcomes::DatabaseOutcomes;
use crate::maintenance::{self, CounterTraces};
use crate::probe::{Probe, StatementsAccess};
use crate::reads::sources;
use crate::scan::pressure::ScanPressure as Pressure;
use crate::scan::{PostgresStatement as QueryStat, PostgresWorkload as Workload, ScanCatalog};
use crate::statements as pg_statements;
use culprit_model::catalog::{ConstraintIssue, Setting};
use culprit_model::{Bounded, Coverage, resources::FileIo};
use culprit_protocol::text_query::ArrayParameter;
use culprit_protocol::text_query::{QueryRead, query, query_one};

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
    let pressure = pressure.get_or_insert_with(Pressure::default);
    let stored = storage(client, probe).await;
    let mut counted_from = None;
    if let Some(stored) = coverage.read(&crate::PostgresRead::HeapStorage.source(), stored) {
        let named = pressure.native.connection_outcomes.as_ref().and_then(DatabaseOutcomes::reset);
        let traces = stored
            .first()
            .map_or_else(|| CounterTraces { reset: named, oldest_use: None }, maintenance::HeapStorage::traces);
        counted_from = counters_start(client, probe, &traces, &mut coverage).await;
        let details = stored.into_iter().map(|table| maintenance::project_table_storage(table, counted_from.as_ref()));
        let mut by_table: HashMap<_, _> = details.collect();
        // Without the estimate, the updates that didn't fit on their page still stand.
        for (table, bytes) in coverage.read(&sources::BLOAT_ESTIMATE, bloat(client).await).unwrap_or_default() {
            if let Some(details) = by_table.get_mut(&table) {
                details.storage.bloat_bytes = Some(bytes);
            }
        }
        for t in &mut catalog.tables {
            if let Some(details) = by_table.remove(&(t.schema.clone(), t.name.clone())) {
                (t.storage, t.counted_from) = (Some(details.storage), details.counted_from);
            }
        }
    }
    pressure.record_database(counted_from.as_ref());
    if let Some(list) = coverage.read_bounded(&sources::CONSTRAINTS, constraints(client).await) {
        catalog.constraints = list;
    }
    for setting in coverage.read(&sources::ADVICE_SETTINGS, advice_settings(client).await).unwrap_or_default() {
        if !settings.iter().any(|current| current.name.eq_ignore_ascii_case(&setting.name)) {
            settings.push(setting);
        }
    }
    if let Some(files) = coverage.read(&sources::FILE_LATENCY, files(client, probe.version_num).await) {
        pressure.base.keep_files(files);
    }
    let replication = crate::PostgresRead::Replication.source();
    if probe.version_num >= 100_000
        && let Some(acquired) =
            coverage.read(&replication, crate::reads::native::replication::acquire(client, probe.platform).await)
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
    relation: &crate::family::QuotedRelation,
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
    let layout = crate::reads::native::statements::Layout::for_version(version_num);
    let Some(sql) = pg_statements::statement_costs_sql(
        relation,
        version_num,
        layout.toplevel,
        &crate::reads::native::statements::scan_identity_projection(&layout),
        &crate::reads::native::statements::scan_identity_group(&layout),
    ) else {
        return Ok(());
    };
    let rows =
        client.query_array_rows(&sql, ArrayParameter::Signed(ids), culprit_model::limits::MAX_RESULT_ROWS).await?;
    pg_statements::attach_cost_rows(queries, &rows)
}

async fn storage(client: &mut impl QueryRead, probe: &Probe) -> culprit_model::Result<Vec<maintenance::HeapStorage>> {
    let sql = maintenance::heap_storage_sql(probe.version_num);
    query(client, &sql).await?.iter().map(maintenance::decode_heap_storage).collect()
}

/// Since when the database's counters can have run at the most. If the last reset doesn't say it, this asks when the
/// server's data was set up. Aurora has no such data of its own.
async fn counters_start(
    client: &mut impl QueryRead,
    probe: &Probe,
    traces: &CounterTraces,
    coverage: &mut Coverage,
) -> Option<culprit_model::CountedFrom> {
    if let Some(reset) = traces.start(None) {
        return Some(reset);
    }
    if probe.version_num < crate::instance::MIN_INSTANCE_VERSION
        || probe.platform == Some(culprit_model::Platform::AmazonAurora)
    {
        return None;
    }
    let answer = query(client, maintenance::SET_UP_SQL).await.and_then(|rows| {
        let row = rows.first().ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())?;
        maintenance::decode_set_up(row)
    });
    traces.start(coverage.read(&sources::SET_UP, answer).as_ref())
}

/// The estimated bloat of every table. A list that was cut would leave out columns, and so estimate too much. It asks for
/// no more rows than the session takes: one more would stop the statement, and end its connection.
async fn bloat(client: &mut impl QueryRead) -> culprit_model::Result<HashMap<(String, String), f64>> {
    let limit = culprit_model::limits::MAX_RESULT_ROWS;
    let sql = maintenance::bloat_sql(u32::try_from(limit).unwrap_or(u32::MAX));
    let rows = query(client, &sql).await?;
    if rows.len() >= limit {
        return Err(culprit_protocol::CollectionStop::RowLimit.error());
    }
    Ok(maintenance::bloat_estimates(&rows))
}

async fn constraints(client: &mut impl QueryRead) -> culprit_model::Result<Bounded<ConstraintIssue>> {
    use crate::family::catalog::{CatalogRow, DefinitionKind, DefinitionRead, DefinitionText};

    DefinitionRead::new(DefinitionKind::UnvalidatedChecks, 0, DefinitionText::Withheld)
        .acquire(|sql, limit| async move { client.query(&sql, limit).await })
        .await?
        .read_as(|rows| {
            let issue = |row: CatalogRow| crate::catalog_scan::project_check_constraint(&row.properties);
            Ok(rows.into_iter().filter_map(issue).collect())
        })
}

async fn advice_settings(client: &mut impl QueryRead) -> culprit_model::Result<Vec<Setting>> {
    let rows = crate::reads::native::settings::observations(client, crate::settings::ADVICE).await?;
    rows.iter().map(|row| crate::settings::cohort::project(row).ok_or_else(crate::reads::native::invalid)).collect()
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
    use crate::reads::sources;
    use culprit_model::{
        CountedFrom, CounterStart,
        coverage::{SourceState, source_outcome},
        resources::signal_id,
    };
    use culprit_protocol::{
        CollectionStop,
        text_query::{Row, scripted::Reader},
    };

    /// HOT updates are judged without the bloat estimate, so their source stays whole.
    #[tokio::test]
    async fn an_unread_bloat_estimate_leaves_the_table_storage_whole() {
        let timed_out = || Err(CollectionStop::TimedOut.error());
        let probe =
            crate::probe::decode_probe(&Row::from_fields([]), "db.invalid", crate::reads::fixture_owner()).probe;
        let mut reader = Reader {
            replies: std::iter::once(Ok(vec![])).chain(std::iter::repeat_with(timed_out).take(20)).collect(),
            ..Reader::default()
        };
        let (mut catalog, mut pressure) = Default::default();
        let coverage =
            super::collect(&mut reader, &probe, &mut catalog, &mut None, &mut Vec::new(), &mut pressure).await;
        let state = |source: &culprit_model::Source| source_outcome(&coverage.outcomes(), source.name).unwrap().state;
        assert_eq!(state(&sources::TABLE_STORAGE), SourceState::Collected);
        assert_eq!(state(&sources::BLOAT_ESTIMATE), SourceState::Unavailable);
    }

    /// PostgreSQL 15 and later knows no reset until the first one. Then the server's data dates the counters.
    #[tokio::test]
    async fn the_servers_data_dates_counters_that_were_never_reset() {
        let row = |fields: &[(&str, Option<&str>)]| {
            Row::from_fields(fields.iter().map(|(name, value)| ((*name).to_owned(), value.map(str::to_owned))))
        };
        let table = |reset, used| {
            let empty = ["hot", "new_page", "planner_rows", "fillfactor"].map(|name| (name, None));
            let named = [("relation_oid", Some("7")), ("schema_name", Some("app")), ("table_name", Some("orders"))];
            row(&[&empty[..], &named, &[("stats_reset", reset), ("oldest_use", used)]].concat())
        };
        let set_up = || row(&[("set_up_seconds", Some("1790000000"))]);
        let reset_at = "2026-10-01T00:00:00Z";
        let since_set_up = Some(("2026-09-21T14:13:20Z", CounterStart::ServerSetUp));
        for (reset, used, platform, expected, asked) in [
            (None, None, None, since_set_up, true),
            (Some(reset_at), None, None, Some((reset_at, CounterStart::StatisticsReset)), false),
            // Somebody reset a single table then.
            (Some(reset_at), Some("2026-09-25T00:00:00Z"), None, since_set_up, true),
            (None, None, Some(culprit_model::Platform::AmazonAurora), None, false),
        ] {
            let mut probe =
                crate::probe::decode_probe(&Row::from_fields([]), "db.invalid", crate::reads::fixture_owner()).probe;
            (probe.version_num, probe.platform) = (170_000, platform);
            let mut reader =
                Reader { replies: [Ok(vec![table(reset, used)]), Ok(vec![set_up()])].into(), ..Reader::default() };
            let mut coverage = culprit_model::Coverage::default();
            let stored = super::storage(&mut reader, &probe).await.unwrap();
            let from = super::counters_start(&mut reader, &probe, &stored[0].traces(), &mut coverage).await;
            assert_eq!(from.as_ref().map(|from| (from.at.as_str(), from.proof)), expected);
            assert_eq!(reader.calls.len(), if asked { 2 } else { 1 }, "{reset:?} {platform:?}");
        }
    }

    #[tokio::test]
    async fn a_bloat_estimate_from_a_cut_list_is_refused() {
        let limit = culprit_model::limits::MAX_RESULT_ROWS;
        let rows = |count| Ok(vec![Row::from_fields([]); count]);
        let mut reader = Reader { replies: [rows(limit), rows(limit - 1)].into(), ..Reader::default() };
        let error = super::bloat(&mut reader).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
        assert!(super::bloat(&mut reader).await.is_ok());
        // The session stops a statement that returns more.
        assert!(reader.calls[0].ends_with(&format!(" LIMIT {limit}")), "{}", reader.calls[0]);
    }

    // What the session signals are called and what healthy looks like, word for word.
    #[test]
    fn session_signals_in_english() {
        let mut pressure = super::Pressure::default();
        let read = crate::reads::native::sessions::tests::snapshot(crate::reads::native::sessions::tests::values());
        let start = read.reset().map(|at| CountedFrom { at, proof: CounterStart::StatisticsReset });
        pressure.native.connection_outcomes = Some(read);
        pressure.record_database(start.as_ref());
        let of_sessions =
            pressure.base.signals.into_iter().skip_while(|signal| signal.key != signal_id::NEW_CONNECTIONS);
        let said: Vec<_> = of_sessions.map(|s| (s.label, s.healthy.map(|text| text.to_string()))).collect();
        assert_eq!(said, [("New connections".into(), None), ("Sessions with a lost client connection".into(), None)]);
    }
}

#[cfg(test)]
#[path = "signals/entry_identity_tests.rs"]
mod entry_identity_tests;
