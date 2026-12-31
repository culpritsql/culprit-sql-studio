//! Signals beyond time and reads, for MySQL and MariaDB: errors and warnings per statement digest (and the error code
//! recent failed runs raised), file I/O latency (performance_schema), connections opened and threads created, replica
//! status, and column histograms.
mod connection_outcomes;
mod replication;

use std::collections::{BTreeSet, HashMap};

use crate::reads::session::Value;
use crate::scan::{
    ScanOperations, ScanOriginals, needs_replica_privilege,
    signals::{
        self as declared, HISTORY_ERROR_TABLES, SERVER_VARIABLE_NAMES, TABLE_PARTITIONS_SQL, TABLE_TRIGGERS_SQL,
        unencrypted_tcp_sessions_sql,
    },
};
use culprit_model::{
    Bounded, Coverage, PostureSnapshot, Result, SnapshotBaseFields,
    catalog::{ColumnHistogram, Setting, TableStat},
    coverage::UnmatchedTables,
    limits::MAX_RESULT_ROWS,
    resources::FileIo,
    workload::{QueryStat, Workload},
};
use culprit_protocol::{CollectionTarget, SourceShutdown};

use crate::grants::Grants;
use crate::names::{CountedTables, Names};
use crate::probe::Probe;
use crate::reads::session::{query, query_with};
use crate::reads::sources;

pub struct Readings {
    operations: ScanOperations,
    replication: Result<replication::Reading>,
    connections: Result<connection_outcomes::Reading>,
    posture: PostureSnapshot,
}

impl Readings {
    pub fn settle(self, base: &mut SnapshotBaseFields, shutdown: SourceShutdown, grants: &Grants) -> ScanOriginals {
        let (channels, coverage) = replication::settle(self.replication, shutdown);
        super::collect::record_coverage(base, coverage, grants);
        let (connections, coverage) = connection_outcomes::settle(self.connections, shutdown);
        connection_outcomes::replace_coverage(base, coverage, grants);
        if let Some(channels) = &channels
            && let Some(pressure) = &mut base.pressure
        {
            pressure.replicas = channels.replicas();
        }
        ScanOriginals {
            operations: self.operations,
            channels,
            connections,
            posture: self.posture,
            ..Default::default()
        }
    }
}

/// Read on the caller's session. Native channel and connection results remain provisional until shutdown.
pub async fn collect(
    conn: &mut impl crate::reads::session::QueryRead,
    probe: &Probe,
    base: &mut SnapshotBaseFields,
    workload: Option<&mut Workload>,
    target: CollectionTarget,
) -> Readings {
    let mut coverage = Coverage::default();
    let mariadb = probe.flavor == crate::reads::Flavor::Mariadb;
    let (operations, operations_coverage) = crate::reads::acquire::operations::collect(conn, probe).await;
    super::collect::record_coverage(base, operations_coverage, &probe.grants);
    if !probe.performance_schema {
        for source in [&sources::QUERY_ERRORS, &sources::FILE_LATENCY] {
            let off = culprit_model::message!("provider.mysql.probe.performance_schema_off");
            coverage.recorded(source, culprit_model::SourceState::Unavailable, off);
        }
    }
    if probe.performance_schema
        && let Some(workload) = workload
    {
        let codes = attach_errors(conn, probe.names(), &mut workload.queries).await;
        if let Some(codes) = coverage.read(&sources::QUERY_ERRORS, codes) {
            coverage.read(&sources::ERROR_CODES, codes);
        }
    }
    base.histograms = histograms(conn, probe, &base.tables, &mut coverage).await;
    attach_table_metadata(conn, &probe.database, &mut base.tables, &mut coverage).await;
    if probe.performance_schema
        && let Some(files) = coverage.read_bounded(&sources::FILE_LATENCY, files(conn).await)
    {
        base.pressure.get_or_insert_default().keep_files(files);
    }
    let unencrypted_sessions = if probe.performance_schema {
        let sessions = unencrypted_tcp_sessions(conn, probe.names()).await;
        let name = culprit_model::message!("provider.mysql.source.unencrypted_sessions");
        coverage.read_value(&sources::SIGNALS, name, sessions).flatten()
    } else {
        None
    };
    let connections = connection_outcomes::read(conn, target).await;
    // What replication and connection advice depend on: whether this server takes writes, and its thread cache.
    let variables =
        coverage.read(&sources::SERVER_VARIABLES, server_variables(conn).await).unwrap_or_else(HashMap::new);
    // Product/version-specific monitoring privilege; only relevant when replication is configured.
    let mut replicas = replication::read(conn, probe.flavor, &probe.version).await;
    if let Ok(reading) = &mut replicas
        && let Some(error) = reading.error.take()
    {
        let error = if error.code == culprit_model::ErrorCode::PermissionDenied && error.detail.is_none() {
            let message = needs_replica_privilege(&error.message, mariadb, &probe.version);
            error.with_message(message)
        } else {
            error
        };
        reading.error = Some(error);
    }
    if let Some(value) = variables.get("thread_cache_size")
        && !base.settings.iter().any(|setting| setting.name.eq_ignore_ascii_case("thread_cache_size"))
    {
        base.settings.push(Setting {
            name: "thread_cache_size".into(),
            value: value.clone(),
            default_value: None,
            scope: "server".into(),
        });
    }
    let auditing_enabled = crate::audit_trail::read(conn, probe, &mut coverage).await;
    let posture = PostureSnapshot {
        unencrypted_sessions,
        auditing_enabled,
        page_checksums: crate::settings::page_checksums(&base.settings),
        ..Default::default()
    };
    super::collect::record_coverage(base, coverage, &probe.grants);
    Readings { operations, replication: replicas, connections, posture }
}

/// Count each statement's errors. The inner result is the read of their codes: without it the counts still stand.
async fn attach_errors(
    conn: &mut impl crate::reads::session::QueryRead,
    names: Names<'_>,
    queries: &mut [QueryStat],
) -> culprit_model::Result<culprit_model::Result<()>> {
    let digests: Vec<String> = queries.iter().filter_map(|q| q.query_hash.clone()).collect();
    if digests.is_empty() {
        return Ok(Ok(()));
    }
    let database = names.of_statements()?;
    let params = || {
        let mut p = vec![Value::from(database)];
        p.extend(digests.iter().cloned().map(Value::from));
        p
    };
    let rows = query_with(conn, &declared::digest_errors_sql(digests.len()), params()).await?;
    let mut codes: HashMap<String, HashMap<u32, f64>> = HashMap::new();
    let mut read = Ok(());
    for table in HISTORY_ERROR_TABLES {
        match query_with(conn, &declared::history_errors_sql(table, digests.len()), params()).await {
            Ok(rows) => declared::record_error_codes(&rows, &mut codes),
            Err(error) => read = read.and(Err(error)),
        }
    }
    declared::attach_digest_errors(queries, &rows, &codes);
    Ok(read)
}

/// Every file, as far as one read can carry them.
async fn files(conn: &mut impl crate::reads::session::QueryRead) -> culprit_model::Result<Bounded<FileIo>> {
    let rows = query(conn, &declared::file_io_sql(MAX_RESULT_ROWS)).await?;
    Ok(Bounded::of(declared::decode_file_io(&rows), MAX_RESULT_ROWS - 1))
}

async fn server_variables(
    conn: &mut impl crate::reads::session::QueryRead,
) -> culprit_model::Result<HashMap<String, String>> {
    Ok(crate::reads::variables::variables(conn, SERVER_VARIABLE_NAMES).await?.into_iter().collect())
}

async fn unencrypted_tcp_sessions(
    conn: &mut impl crate::reads::session::QueryRead,
    names: Names<'_>,
) -> culprit_model::Result<Option<u64>> {
    let sql = unencrypted_tcp_sessions_sql(names.flavor);
    let rows = query_with(conn, &sql, vec![Value::from(names.listed()?)]).await?;
    rows.first().map_or(Ok(None), |row| row.unsigned("unencrypted_sessions"))
}

/// The histograms of these tables. One of another table is left out, and `coverage` says so.
async fn histograms(
    conn: &mut impl crate::reads::session::QueryRead,
    probe: &Probe,
    tables: &[TableStat],
    coverage: &mut Coverage,
) -> Option<Vec<ColumnHistogram>> {
    let tables = probe.names().tables(tables.iter().map(|table| table.name.clone()));
    let read = histograms_by_table(conn, probe.names(), &tables, &probe.version).await;
    let (found, unmatched) = coverage.read(&sources::HISTOGRAMS, read)?;
    if let Some(tables) = unmatched {
        coverage.partial(&sources::HISTOGRAMS, tables.message(sources::HISTOGRAMS.name));
    }
    found
}

/// The histograms, and the tables that have one but aren't in `tables`.
async fn histograms_by_table(
    conn: &mut impl crate::reads::session::QueryRead,
    names: Names<'_>,
    tables: &CountedTables,
    version: &str,
) -> culprit_model::Result<(Option<Vec<ColumnHistogram>>, Option<UnmatchedTables>)> {
    if !declared::histograms_supported(names.flavor, version) {
        return Ok((None, None));
    }
    let sql = crate::reads::native::catalog::histogram_query(names.flavor);
    let mut rows = query_with(conn, &sql, vec![Value::from(names.listed()?)]).await?;
    names.as_in_the_catalog(&mut rows, &["schema_name"])?;
    let (mut found, mut unmatched) = (Vec::new(), BTreeSet::new());
    for histogram in declared::decode_histograms(&rows) {
        match tables.in_the_catalog(&histogram.table) {
            Some(table) => found.push(ColumnHistogram { table, ..histogram }),
            None => _ = unmatched.insert(histogram.table),
        }
    }
    Ok((Some(found), UnmatchedTables::of(unmatched, None)))
}

async fn attach_table_metadata(
    conn: &mut impl crate::reads::session::QueryRead,
    database: &str,
    tables: &mut [TableStat],
    coverage: &mut Coverage,
) {
    let triggers = query_with(conn, TABLE_TRIGGERS_SQL, vec![Value::from(database)]).await;
    if let Some(rows) = coverage.read_rows(&sources::TRIGGERS, triggers) {
        declared::attach_table_triggers(&rows, tables);
    }
    let partitions = query_with(conn, TABLE_PARTITIONS_SQL, vec![Value::from(database)]).await;
    if let Some(rows) = coverage.read_rows(&sources::PARTITIONS, partitions) {
        declared::attach_table_partitions(&rows, tables);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::testing::{Read, complete};
    use culprit_model::coverage::{SourceState, source_outcome};
    use culprit_protocol::CollectionStop;

    #[test]
    fn every_file_is_read_and_a_server_with_more_than_one_read_can_carry_says_so() {
        let row = |at: usize| {
            crate::reads::session::Rec::from_values(vec![
                ("file_name", Value::Bytes(format!("./shop/orders{at}.ibd").into_bytes())),
                ("event_name", Value::Bytes(b"wait/io/file/innodb/innodb_data_file".to_vec())),
                ("read_count", Value::UInt(10)),
                ("read_ps", Value::UInt(1_000_000_000)),
            ])
        };
        let read = |rows: usize| {
            let mut session = Read::with(vec![Ok((0..rows).map(row).collect())]);
            let read = complete(files(&mut session)).unwrap().into_parts();
            assert!(session.queries[0].0.ends_with("LIMIT 10000"), "{}", session.queries[0].0);
            (read.0.len(), read.1)
        };
        assert_eq!(read(30), (30, false));
        assert_eq!(read(9_999), (9_999, false));
        assert_eq!(read(10_000), (9_999, true));
    }

    #[test]
    fn error_counts_stand_without_the_codes_that_could_not_be_read() {
        use crate::reads::{acquire::workload::tests::recorded, session::Rec};
        let refused = || Err(CollectionStop::TimedOut.error());
        let shop = || crate::names::stored(crate::reads::Flavor::Mysql, "shop");
        let counts = || {
            let row = vec![("digest", "ab".into()), ("errors", Value::UInt(4)), ("warnings", Value::UInt(1))];
            Ok(vec![Rec::from_values(row)])
        };
        let codes = || {
            let row = vec![("digest", "ab".into()), ("code", Value::UInt(1205)), ("n", Value::UInt(3))];
            Ok(vec![Rec::from_values(row)])
        };
        for (replies, readable, coded) in [
            (vec![counts(), codes(), codes()], true, true),
            (vec![counts(), refused(), codes()], false, true),
            (vec![counts(), codes(), refused()], false, true),
            (vec![counts(), refused(), refused()], false, false),
        ] {
            let mut queries = [recorded("ab")];
            let read = complete(attach_errors(&mut Read::with(replies), shop(), &mut queries)).unwrap();
            assert_eq!(read.is_ok(), readable);
            let costs = queries[0].costs.as_ref().unwrap();
            assert_eq!(costs.failed, Some(4.0));
            assert_eq!(costs.top_error.is_some(), coded);
        }
        let mut queries = [recorded("ab")];
        assert!(complete(attach_errors(&mut Read::with(vec![refused()]), shop(), &mut queries)).is_err());
        assert!(complete(attach_errors(&mut Read::with(vec![]), shop(), &mut [])).unwrap().is_ok());
    }

    /// The server has the histogram of `Stock` under `stock`, and somebody made `gone` after the tables were read.
    #[test]
    fn a_histogram_belongs_to_the_table_of_the_catalog_and_one_without_a_table_is_left_out_and_named() {
        use crate::{
            names::Spelling,
            reads::{acquire::catalog::tests::table, session::Rec},
        };
        let listed = |table: &str| {
            let names = [("schema_name", "shop"), ("table_name", table), ("column_name", "day"), ("kind", "singleton")];
            Rec::from_values(names.map(|(name, value)| (name, value.into())).into())
        };
        let read = |spelling| {
            let mysql = crate::reads::acquire::probe::fixture(crate::reads::Flavor::Mysql, true);
            let probe = Probe { database: "Shop".into(), version: "8.4.13".into(), spelling, ..mysql };
            let mut session = Read::with(vec![Ok(vec![listed("stock"), listed("gone")])]);
            let mut coverage = Coverage::default();
            let tables = [table("Stock")];
            let found = complete(histograms(&mut session, &probe, &tables, &mut coverage)).unwrap();
            let outcome = source_outcome(&coverage.outcomes(), sources::HISTOGRAMS.name).cloned().unwrap();
            let said = outcome.reason_text().unwrap_or_default().to_owned();
            (found.into_iter().map(|histogram| histogram.table).collect::<Vec<_>>(), outcome.state, said)
        };
        let (tables, state, said) = read(Spelling::Folded("shop".into()));
        assert_eq!((tables, state), (vec!["Stock".into()], SourceState::Partial));
        assert!(said.contains("the table gone"), "{said}");
        let both = vec!["stock".into(), "gone".into()];
        assert_eq!(read(Spelling::Stored), (both, SourceState::Collected, String::new()), "`stock` is another table");
    }

    #[test]
    fn unread_triggers_and_partitions_are_recorded_apart() {
        for (failed, read) in [(sources::TRIGGERS, sources::PARTITIONS), (sources::PARTITIONS, sources::TRIGGERS)] {
            let mut replies = vec![Ok(vec![]), Ok(vec![])];
            replies[usize::from(failed.name == sources::PARTITIONS.name)] = Err(CollectionStop::TimedOut.error());
            let mut coverage = Coverage::default();
            complete(attach_table_metadata(&mut Read::with(replies), "shop", &mut [], &mut coverage));
            let (_, _, notes, outcomes) = coverage.into_parts();
            assert_eq!(source_outcome(&outcomes, failed.name).unwrap().state, SourceState::Unavailable);
            assert_eq!(source_outcome(&outcomes, read.name).unwrap().state, SourceState::Empty);
            assert_eq!(notes.iter().map(|note| note.collector.as_str()).collect::<Vec<_>>(), [failed.name]);
        }
    }
}
