//! Assemble a portable scan and the native sample from one held read-only file session.
mod pragmas;
#[cfg(test)]
mod tests;
mod triggers;

use culprit_model::catalog::options;
use pragmas::FilePragmas;
use std::collections::{BTreeMap, HashMap, HashSet};

use culprit_model::{
    Capability, Counter, Coverage, DatabaseIdentity, DatabaseLocation, Error, ErrorCode, MeasurementScope, Result,
    ServerInfo, SourceState, UtcInstant,
    catalog::{ColumnInfo, ForeignKey, IndexStat, TableStat},
    error::{DatabaseFailure, FailureClass},
    i18n::Message,
    snapshot::{Environment, SnapshotBase, SnapshotBaseFields},
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::{CollectionStop, saved_scan::ObservedFact};

use crate::{
    ID,
    catalog::{self, ColumnRow, ForeignKeyRow, IndexOrigin, IndexRow, ObjectKind, SchemaRow, optional, value},
    evidence::SqliteFact,
    file::{self, CLOCK_SQL, DBSTAT, FilePragma},
    foreign_keys::{self, BrokenForeignKeys},
    invalid,
    reads::{CATALOG_SOURCE, FOREIGN_KEY_CHECK, Read, SIZES_SOURCE, STAT_SOURCE, STATISTICS_SOURCE, WAL_FILE},
    session::{FileSession, NativeRow, Session},
};

pub trait ScanSession: FileSession {
    /// How long all reads of the whole file may take together. A rollback journal makes writers wait for them.
    fn allow_whole_file(&mut self, budget_ms: u32);
    /// Read in what is left of that time. [`ErrorCode::Timeout`] says that it ran out.
    fn read_whole_file(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>>;
}

/// Only SQLite Knowledge constructs this settled value. The host supplies the saved format and union tag.
pub struct SqliteAcquisition {
    base: SnapshotBase,
    wal: Option<file::SqliteFileHealth>,
    broken_keys: Option<BrokenForeignKeys>,
    checked: Vec<ObservedFact<SqliteFact>>,
}

impl SqliteAcquisition {
    pub fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub fn into_parts(self) -> (SnapshotBase, Vec<ObservedFact<SqliteFact>>) {
        let wal = self.wal.map(|health| (WAL_FILE, SqliteFact::FileHealth(Box::new(health))));
        let broken_keys =
            self.broken_keys.map(|keys| (FOREIGN_KEY_CHECK, SqliteFact::BrokenForeignKeys(Box::new(keys))));
        let about_the_file = |(source, fact)| ObservedFact { source, scope: MeasurementScope::Database, fact };
        let of_the_scan = wal.into_iter().chain(broken_keys).map(about_the_file);
        (self.base, of_the_scan.chain(self.checked).collect())
    }

    /// Records what the scan was asked for, and what of it this engine can't give.
    pub fn with_request(mut self, options: &SnapshotOptions, engine_label: &str) -> Result<Self> {
        let mut coverage = Coverage::default();
        if options.collect_shared_resources {
            coverage.shared_resource_details_unavailable_in(engine_label);
        }
        if options.collect_request_memory {
            coverage.request_memory_unavailable_in(engine_label);
        }
        let mut fields = self.base.into_fields();
        fields.scan_request = Some(options.summary());
        self.base = SnapshotBase::assemble(fields, coverage)?;
        Ok(self)
    }

    pub fn with_elapsed_ms(mut self, duration_ms: f64) -> Result<Self> {
        let mut fields = self.base.into_fields();
        fields.duration_ms = duration_ms;
        self.base = SnapshotBase::assemble(fields, Coverage::default())?;
        Ok(self)
    }
}

pub(crate) fn scalar(session: &mut impl Session, statement: &str) -> Result<String> {
    let rows = session.query(statement, &[])?;
    value(rows.first().ok_or_else(invalid)?, 0).map(str::to_owned)
}

pub(crate) fn pragma(session: &mut impl Session, key: FilePragma) -> Result<String> {
    scalar(session, key.sql())
}

fn server_info(session: &mut impl Session, database: String, measurements: &FilePragmas) -> ServerInfo {
    ServerInfo {
        engine: ID,
        product: "SQLite".into(),
        version: scalar(session, file::VERSION_SQL).unwrap_or_default(),
        edition: None,
        cloud: None,
        platform: None,
        database,
        database_size_bytes: measurements.database_bytes().map(|bytes| bytes.get() as f64),
        started_at: None,
        read_only_session: true,
        capabilities: Vec::new(),
        missing: Vec::new(),
    }
}

pub fn probe(session: &mut impl Session, database: String) -> ServerInfo {
    let mut coverage = Coverage::default();
    let stat1 = coverage.read(&STATISTICS_SOURCE, catalog::exists(session, STAT_SOURCE));
    let measurements =
        FilePragmas::read(session, [FilePragma::JournalMode, FilePragma::PageSize, FilePragma::PageCount]);
    record_capabilities(&mut coverage, stat1.unwrap_or(false), measurements.whole_file_budget(session).map(|_| ()));
    let (have, missing, _) = coverage.finish();
    ServerInfo { capabilities: have, missing, ..server_info(session, database, &measurements) }
}

/// `reads` is the table, whose rows a check can look at as they are.
pub fn acquire(
    session: &mut impl ScanSession,
    reads: &[Read],
    database: String,
    identity: Option<DatabaseIdentity>,
    connection: String,
    environment: Environment,
) -> Result<SqliteAcquisition> {
    let taken_at = UtcInstant::parse(&scalar(session, CLOCK_SQL)?)?;
    let mut coverage = Coverage::default();
    let objects = catalog::objects(session)?;
    let table_count = objects.iter().filter(|row| row.kind == ObjectKind::Table).count();
    coverage.completed(&CATALOG_SOURCE, table_count);
    let measurements = FilePragmas::read(session, FilePragma::ALL);
    let allowed = measurements.read_budget();
    if let Ok(budget) = allowed {
        session.allow_whole_file(budget);
    }
    let (sizes, measured_rows, whole) = match measurements.whole_file_budget(session).and_then(|_| {
        let rows = session.read_whole_file(DBSTAT, &[]).map_err(|error| whole_file_stopped(&error))?;
        object_sizes(&objects, &rows).map_err(|error| {
            culprit_model::message!("provider.sqlite.sizes.reading_stopped", error = error.message_source())
        })
    }) {
        Ok((bytes, rows)) => {
            coverage.completed(&SIZES_SOURCE, bytes.len());
            (bytes, rows, Ok(()))
        }
        Err(why) => {
            coverage.source_failed(&SIZES_SOURCE, &Error::internal(sizes_unknown(&why)));
            (HashMap::new(), HashMap::new(), Err(why))
        }
    };
    let statistics = coverage.read(&STATISTICS_SOURCE, catalog::statistics(session));
    record_capabilities(&mut coverage, matches!(&statistics, Some(Some(_))), whole);
    let mut rows = HashMap::<String, f64>::new();
    let analyzed_indexes = match statistics {
        Some(Some(statistics)) => {
            coverage.completed(&STATISTICS_SOURCE, statistics.len());
            let mut indexes = HashSet::new();
            for stat in statistics {
                if let Some(index) = stat.index {
                    indexes.insert(index.to_ascii_lowercase());
                }
                let count = stat.estimates[0].get() as f64;
                let estimate = rows.entry(stat.table.to_ascii_lowercase()).or_insert(count);
                *estimate = estimate.max(count);
            }
            Some(indexes)
        }
        Some(None) => {
            coverage
                .not_applicable(&STATISTICS_SOURCE, culprit_model::message!("provider.sqlite.statistics.not_analyzed"));
            Some(HashSet::new())
        }
        None => None,
    };
    for (name, count) in measured_rows {
        rows.insert(name.to_ascii_lowercase(), count);
    }

    let mut tables = Vec::new();
    let mut indexes = Vec::new();
    let mut columns = Vec::new();
    let mut raw_columns_by_table: Vec<(String, Vec<ColumnRow>)> = Vec::new();
    let mut raw_foreign_keys_by_table: Vec<(String, Vec<ForeignKeyRow>)> = Vec::new();
    let mut definitions = HashMap::<String, Option<&str>>::new();
    for row in objects.iter().filter(|row| row.kind == ObjectKind::Index) {
        let key = row.name.to_ascii_lowercase();
        if let Some(sql) = row.definition.as_deref() {
            definitions.entry(key).and_modify(|slot| *slot = None).or_insert(Some(sql));
        } else {
            definitions.insert(key, None);
        }
    }
    let mut table_name_counts = HashMap::<String, usize>::new();
    let mut object_name_counts = HashMap::<String, usize>::new();
    for row in &objects {
        *object_name_counts.entry(row.name.to_ascii_lowercase()).or_default() += 1;
        if row.kind == ObjectKind::Table {
            *table_name_counts.entry(row.name.to_ascii_lowercase()).or_default() += 1;
        }
    }
    for row in objects.iter().filter(|row| row.kind == ObjectKind::Table) {
        let name = &row.name;
        let folded_table = name.to_ascii_lowercase();
        let unique_table = table_name_counts.get(&folded_table) == Some(&1);
        let unique_object = object_name_counts.get(&folded_table) == Some(&1);
        let table_columns = match catalog::columns(session, name) {
            Ok(columns) => columns,
            Err(error) if row.virtual_table => {
                coverage.partial_table(
                    &CATALOG_SOURCE,
                    &format!("main.{name}"),
                    columns_unavailable(name, &error.message),
                );
                Vec::new()
            }
            Err(error) => return Err(error),
        };
        let has_pk = table_columns.iter().any(|column| column.primary_key_position > 0);
        let own_indexes = indexes.len();
        if !row.virtual_table {
            let table_indexes = catalog::indexes(session, name)?;
            let mut local_index_counts = HashMap::<String, usize>::new();
            for index in &table_indexes {
                *local_index_counts.entry(index.name.to_ascii_lowercase()).or_default() += 1;
            }
            for index in table_indexes {
                let folded_index = index.name.to_ascii_lowercase();
                let unique_index = local_index_counts.get(&folded_index) == Some(&1)
                    && object_name_counts.get(&folded_index).is_none_or(|&count| count <= 1);
                let sql = unique_index.then(|| definitions.get(&folded_index).copied().flatten()).flatten();
                let bytes = unique_index.then(|| sizes.get(&folded_index).copied()).flatten();
                let mut projected = project_index(index, row.without_rowid.unwrap_or(false), sql, bytes);
                projected.has_statistics = unique_index
                    .then(|| analyzed_indexes.as_ref().map(|names| names.contains(&folded_index)))
                    .flatten();
                indexes.push(projected);
            }
        }
        let table_rows = unique_table.then(|| rows.get(&folded_table).copied()).flatten();
        let table_bytes = (unique_table && unique_object).then(|| sizes.get(&folded_table).copied()).flatten();
        tables.push(table(row, table_rows, table_bytes, size_of(&indexes[own_indexes..]), has_pk));
        for column in table_columns.iter().filter(|column| column.hidden != 1).cloned() {
            columns.push(project_column(column)?);
        }
        raw_columns_by_table.push((name.clone(), table_columns));
        if !row.virtual_table {
            raw_foreign_keys_by_table.push((name.clone(), catalog::foreign_keys(session, name)?));
        }
    }
    let keys = resolve_foreign_keys(&tables, &raw_columns_by_table, raw_foreign_keys_by_table);
    if let Err(error) = attach_triggers(session, &mut tables, &mut coverage) {
        coverage.source_failed(&CATALOG_SOURCE, &error);
    }

    let server = server_info(session, database.clone(), &measurements);
    let full_read_ms = measurements.full_read_ms();
    let (settings, wal) = measurements.project(session, &mut coverage);
    // Last, so that a limit they reach costs the scan nothing else.
    let broken_keys = foreign_keys::read(session, allowed, &keys, &mut coverage);
    session.allow_whole_file(full_read_ms);
    let checked = checked_rows(session, reads, &mut coverage);
    let identity = match identity {
        Some(mut selected) => {
            selected.database = database;
            selected
        }
        None => DatabaseIdentity { engine: ID, database, location: DatabaseLocation::Unknown, incarnation: None },
    };
    let base = SnapshotBase::assemble(
        SnapshotBaseFields {
            id: taken_at.as_str().replace(['-', ':'], ""),
            connection,
            environment,
            taken_at,
            duration_ms: 0.0,
            server,
            identity: Some(identity),
            runtime_populations: None,
            workload: None,
            query_families: Vec::new(),
            tables,
            indexes,
            columns,
            foreign_keys: keys,
            missing_indexes: Vec::new(),
            statistics: Vec::new(),
            constraints: Vec::new(),
            histograms: None,
            settings,
            waits: Vec::new(),
            resources: Vec::new(),
            pressure: None,
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            scan_request: None,
            notes: Vec::new(),
            sources: Vec::new(),
            closed: Vec::new(),
        },
        coverage,
    )?;
    Ok(SqliteAcquisition { base, wal, broken_keys, checked })
}

/// Gives every statement only what is left of the time for whole-file reads.
struct InTime<'a, S>(&'a mut S);

impl<S: ScanSession> Session for InTime<'_, S> {
    fn query(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>> {
        self.0.read_whole_file(sql, parameters)
    }
}

impl<S: ScanSession> FileSession for InTime<'_, S> {
    fn wal_bytes(&self) -> Result<Counter> {
        self.0.wal_bytes()
    }
}

/// The rows that a check looks at as they are. The scan asks the same read as a schedule, so a new one needs no line here.
/// Nobody knows how much of the file such a read needs. One that is stopped costs only itself.
fn checked_rows(
    session: &mut impl ScanSession,
    reads: &[Read],
    coverage: &mut Coverage,
) -> Vec<ObservedFact<SqliteFact>> {
    let mut checked = Vec::new();
    for (read, source) in reads.iter().filter_map(|read| Some((read, read.checked?.source()))) {
        match read.checked_rows(&mut InTime(session)) {
            Ok(Some(rows)) => {
                coverage.completed(source, rows.len());
                checked.extend(rows);
            }
            Ok(None) => coverage.recorded(source, SourceState::NotApplicable, None::<Message>),
            Err(error) if took_too_long(&error) => coverage.source_failed(source, &CollectionStop::TimedOut.error()),
            Err(error) => coverage.source_failed(source, &error),
        }
    }
    checked
}

fn took_too_long(error: &Error) -> bool {
    let class = error.diagnostic().and_then(|diagnostic| diagnostic.class);
    // A locked file has the same code, but another reason.
    let is_locked = matches!(
        class,
        Some(FailureClass::Database { kind: DatabaseFailure::Timeout | DatabaseFailure::Contention, .. })
    );
    error.code == ErrorCode::Timeout && !is_locked
}

/// Why a read of the whole file has no result.
pub fn whole_file_stopped(error: &Error) -> Message {
    if took_too_long(error) {
        culprit_model::message!("provider.sqlite.sizes.reading_interrupted")
    } else {
        culprit_model::message!("provider.sqlite.sizes.reading_stopped", error = error.message_source())
    }
}

/// What a foreign key is called, which SQLite only gives a number in its table.
pub(crate) fn foreign_key_name(table: &str, id: u32) -> String {
    format!("{table}_fk_{id}")
}

type ObjectMeasurements = (HashMap<String, f64>, HashMap<String, f64>);

fn object_sizes(objects: &[SchemaRow], rows: &[NativeRow]) -> Result<ObjectMeasurements> {
    let mut without_rowid = HashMap::<String, Option<bool>>::new();
    for row in objects {
        let flag = row.without_rowid == Some(true);
        without_rowid
            .entry(row.name.to_ascii_lowercase())
            .and_modify(|prev| {
                if *prev != Some(flag) {
                    *prev = None;
                }
            })
            .or_insert(Some(flag));
    }
    let mut measured = HashMap::<String, Option<f64>>::new();
    let mut counts = HashMap::<String, Option<f64>>::new();
    for row in rows {
        let name = value(row, 0)?.to_ascii_lowercase();
        let bytes = catalog::field::<u64>(row, 1)? as f64;
        let is_without_rowid = match without_rowid.get(&name).copied() {
            Some(Some(flag)) => flag,
            Some(None) => {
                measured.insert(name.clone(), None);
                counts.insert(name, None);
                continue;
            }
            None => false,
        };
        let count = catalog::field::<u64>(row, if is_without_rowid { 3 } else { 2 })? as f64;
        measured.entry(name.clone()).and_modify(|slot| *slot = None).or_insert(Some(bytes));
        counts.entry(name).and_modify(|slot| *slot = None).or_insert(Some(count));
    }
    Ok((
        measured.into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
        counts.into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
    ))
}

fn attach_triggers(session: &mut impl Session, tables: &mut [TableStat], coverage: &mut Coverage) -> Result<()> {
    let mut incomplete = false;
    let rows = session.query(catalog::TRIGGERS, &[])?;
    for row in rows {
        let (name, tbl, sql) = (value(&row, 0)?, value(&row, 1)?, optional(&row, 2)?);
        let mut matching = tables.iter_mut().filter(|t| t.schema == "main" && t.name.eq_ignore_ascii_case(tbl));
        if let (Some(t), None) = (matching.next(), matching.next()) {
            let event = sql.and_then(triggers::event);
            t.storage
                .get_or_insert_with(culprit_model::catalog::TableStorage::default)
                .options
                .push(options::trigger(name, event.unwrap_or_default()));
            incomplete |= event.is_none();
        }
    }
    if incomplete {
        coverage.partial(&CATALOG_SOURCE, culprit_model::message!("provider.sqlite.triggers.unknown_events"));
    }
    Ok(())
}

/// Table and index sizes weren't measured, and `why`.
pub fn sizes_unknown(why: &Message) -> Message {
    culprit_model::message!("provider.sqlite.sizes.unknown", why = why)
}

/// A virtual table whose module this library lacks: its columns can't be read.
pub fn columns_unavailable(table: &str, error: &str) -> culprit_model::i18n::Message {
    culprit_model::message!("provider.sqlite.catalog.columns_unavailable", table = table, error = error)
}

/// Some of the file's settings the library couldn't report.
pub fn pragmas_partial() -> culprit_model::i18n::Message {
    culprit_model::message!("provider.sqlite.settings.partial")
}

/// The WAL file's size couldn't be read.
pub fn wal_unreadable() -> Message {
    culprit_model::message!("provider.sqlite.wal.unreadable")
}

/// The journal mode couldn't be read, so whether a WAL file applies is unknown.
pub fn journal_mode_unknown() -> Message {
    culprit_model::message!("provider.sqlite.wal.journal_mode_unknown")
}

/// Record what a SQLite snapshot can hold and why any capabilities are missing.
pub fn record_capabilities(coverage: &mut Coverage, stat1: bool, rows: std::result::Result<(), Message>) {
    coverage.delivered(Capability::EstimatedPlans);
    if stat1 {
        coverage.delivered(Capability::Statistics);
    } else {
        coverage.missing_capability(culprit_model::MissingCapability::sql(
            Capability::Statistics,
            culprit_model::message!("provider.sqlite.capability.no_statistics"),
            culprit_model::AdviceSql::from_fragment(culprit_sqlite_portable::advice_fragments::ANALYZE_ALL),
        ));
    }
    match rows {
        Ok(()) => coverage.delivered(Capability::TableStats),
        Err(_) if stat1 => coverage.delivered(Capability::TableStats),
        Err(why) => coverage.lacking(
            Capability::TableStats,
            culprit_model::message!("provider.sqlite.capability.rows_unknown", why = why),
            None,
        ),
    }
    coverage.lacking(
        Capability::QueryLog,
        culprit_model::message!(
            "provider.sqlite.capability.no_query_log",
            add_log = culprit_model::message!("ui.workload_unlock.add_query_log"),
            command = "culprit conn set <name> --query-log <file>"
        ),
        None,
    );
    coverage.lacking(
        Capability::IndexUsage,
        culprit_model::message!("provider.sqlite.capability.no_index_usage"),
        None,
    );
    coverage.lacking(Capability::WaitStats, culprit_model::message!("provider.sqlite.capability.no_waits"), None);
    coverage.lacking(Capability::Sessions, culprit_model::message!("provider.sqlite.capability.no_sessions"), None);
}

/// What a table's indexes take together, when each of them was measured. A clustered key is the table itself.
fn size_of(indexes: &[IndexStat]) -> Option<f64> {
    indexes.iter().filter(|index| !index.is_clustered).map(|index| index.size_bytes).sum()
}

pub(crate) fn table(
    t: &SchemaRow,
    rows: Option<f64>,
    data: Option<f64>,
    index_bytes: Option<f64>,
    has_pk: bool,
) -> TableStat {
    TableStat {
        schema: "main".into(),
        name: t.name.clone(),
        kind: Some(if t.virtual_table { "virtual" } else { "table" }.into()),
        definition: t.definition.clone(),
        rows,
        total_bytes: data.zip(index_bytes).map(|(data, indexes)| data + indexes),
        data_bytes: data,
        index_bytes: data.and(index_bytes),
        has_primary_key: has_pk,
        is_heap: None,
        // SQLite keeps no activity counters for a table: unknown, never zero.
        seq_scans: None,
        seq_rows_read: None,
        index_scans: None,
        inserts: None,
        updates: None,
        deletes: None,
        dead_rows: None,
        modifications_since_analyze: None,
        last_vacuum: None,
        last_analyze: None,
        forwarded_records: None,
        xid_age: None,
        forwarded_fetches: None,
        storage: None,
        in_row_bytes: None,
        lob_bytes: None,
        overflow_bytes: None,
        partition_of: None,
        counters_since: None,
        counted_from: None,
        unfinished_index_operation: None,
    }
}

pub(crate) fn project_column(column: ColumnRow) -> Result<ColumnInfo> {
    Ok(ColumnInfo {
        schema: "main".into(),
        table: column.table,
        name: column.name,
        data_type: column.declared_type,
        nullable: !column.not_null && column.primary_key_position == 0,
        default: column.default_expression,
        generated: column.hidden >= 2,
        ordinal: column.ordinal.checked_add(1).ok_or_else(invalid)?,
    })
}

pub(crate) fn project_index(
    row: IndexRow,
    without_rowid: bool,
    definition: Option<&str>,
    size_bytes: Option<f64>,
) -> IndexStat {
    let name = &row.name;
    let sql = definition.filter(|sql| !sql.is_empty()).map(str::to_owned);
    // An expression key is named by its expression, from the index's CREATE statement: `lower(email)` and
    // `substr(email, 1, 3)` are different indexes. One whose text can't be read is named after its index, so it
    // never matches another's. A key compared by a collation other than BINARY says so (NOCASE serves different
    // queries than the column's own order).
    let terms = sql.as_deref().map(index_terms).unwrap_or_default();
    let keys: Vec<_> = row
        .keys
        .iter()
        .map(|key| {
            let seqno = key.ordinal;
            let column = match &key.column {
                Some(column) => column.clone(),
                None => match terms.get(seqno as usize) {
                    Some(term) => format!("({term})"),
                    None => format!("(expression {} of {name})", seqno + 1),
                },
            };
            let column = if key.descending { format!("{column} DESC") } else { column };
            let coll = key.collation.as_deref().unwrap_or_default();
            let coll = if coll.is_empty() || coll.eq_ignore_ascii_case("BINARY") {
                String::new()
            } else {
                format!("COLLATE {coll}")
            };
            (column, coll)
        })
        .collect();
    let opclasses = keys.iter().any(|(_, c)| !c.is_empty()).then(|| keys.iter().map(|(_, c)| c.clone()).collect());
    let columns: Vec<String> = keys.into_iter().map(|(c, _)| c).collect();
    let filter = if row.partial { sql.as_deref().and_then(partial_filter) } else { None };
    let primary = row.origin == IndexOrigin::PrimaryKey;
    IndexStat {
        filter_facts: None,
        missing_parts: None,
        schema: "main".into(),
        table: row.table,
        name: name.clone(),
        kind: "BTREE".into(),
        columns,
        include: Vec::new(),
        filter,
        is_unique: row.unique,
        is_primary_key: primary,
        is_exclusion: false,
        // A WITHOUT ROWID table is stored in its primary key's b-tree.
        is_clustered: primary && without_rowid,
        is_disabled: false,
        state: None,
        maintained: None,
        has_statistics: None,
        size_bytes,
        // SQLite keeps no usage counters: unknown, never zero.
        reads: None,
        writes: None,
        seeks: None,
        scans: None,
        lookups: None,
        last_read: None,
        definition: sql,
        created_at_latest: None,
        unread_days: None,
        partition_of: None,
        opclasses,
        counters_since: None,
    }
}

fn keyword_positions(sql: &str, kw: &str) -> Vec<usize> {
    let upper = sql.to_ascii_uppercase();
    upper
        .match_indices(kw)
        .filter_map(|(at, _)| {
            let before = sql[..at].chars().last();
            let after = sql[at + kw.len()..].chars().next();
            (before.is_some_and(char::is_whitespace) && after.is_some_and(char::is_whitespace)).then_some(at)
        })
        .collect()
}

/// The key terms of a CREATE INDEX statement, as written: `CREATE INDEX i ON t (lower(email), status DESC)` →
/// `lower(email)`, `status`. Each without its ASC, DESC or COLLATE, which the catalog reports apart.
fn index_terms(sql: &str) -> Vec<String> {
    let Some(&on) = keyword_positions(sql, "ON").first() else { return Vec::new() };
    let Some(open) = sql[on..].find('(').map(|i| on + i) else { return Vec::new() };
    let (mut depth, mut start, mut quote, mut out) = (0i32, open + 1, None::<char>, Vec::new());
    for (i, c) in sql[open..].char_indices().map(|(i, c)| (open + i, c)) {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"' | '`' | '[') => quote = Some(if c == '[' { ']' } else { c }),
            (None, '(') => depth += 1,
            (None, ')') => {
                depth -= 1;
                if depth == 0 {
                    out.push(sql[start..i].to_string());
                    break;
                }
            }
            (None, ',') if depth == 1 => {
                out.push(sql[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.into_iter()
        .map(|t| {
            let mut t = t.trim().to_string();
            loop {
                let u = t.to_ascii_uppercase();
                let cut = [" ASC", " DESC"].iter().find(|w| u.ends_with(*w)).map(|w| t.len() - w.len());
                let cut = cut.or_else(|| u.rfind(" COLLATE ").filter(|at| !u[*at + 9..].trim().contains(' ')));
                match cut {
                    Some(at) => t = t[..at].trim_end().to_string(),
                    None => break t,
                }
            }
        })
        .collect()
}

/// The WHERE of a partial index's CREATE statement.
fn partial_filter(sql: &str) -> Option<String> {
    let &at = keyword_positions(sql, "WHERE").last()?;
    Some(sql[at + "WHERE".len()..].trim().trim_end_matches(';').trim().to_string())
}

fn resolve_foreign_keys(
    tables: &[TableStat],
    columns_by_table: &[(String, Vec<ColumnRow>)],
    foreign_keys_by_table: Vec<(String, Vec<ForeignKeyRow>)>,
) -> Vec<ForeignKey> {
    let unique_table_columns = |target: &str| -> Option<(&str, &[ColumnRow])> {
        let mut matches = columns_by_table.iter().filter(|(name, _)| name.eq_ignore_ascii_case(target));
        let (name, cols) = matches.next()?;
        matches.next().is_none().then_some((name.as_str(), cols.as_slice()))
    };
    let unique_table_name = |target: &str| -> Option<&str> {
        let mut matches = tables.iter().filter(|t| t.schema == "main" && t.name.eq_ignore_ascii_case(target));
        let table = matches.next()?;
        matches.next().is_none().then_some(table.name.as_str())
    };
    let canonical_column = |cols: &[ColumnRow], raw: &str| -> String {
        let mut matches = cols.iter().filter(|c| c.hidden != 1 && c.name.eq_ignore_ascii_case(raw));
        match (matches.next(), matches.next()) {
            (Some(col), None) => col.name.clone(),
            _ => raw.to_owned(),
        }
    };

    let mut out = Vec::new();
    for (table, table_fks) in foreign_keys_by_table {
        let child_cols = unique_table_columns(&table).map(|(_, cols)| cols).unwrap_or(&[]);
        let mut groups: BTreeMap<u32, Vec<ForeignKeyRow>> = BTreeMap::new();
        for row in table_fks {
            groups.entry(row.id).or_default().push(row);
        }
        for (id, mut rows) in groups {
            rows.sort_by_key(|row| row.ordinal);
            for row in &mut rows {
                row.column = canonical_column(child_cols, &row.column);
            }
            let raw_parent = &rows[0].parent_table;
            let parent_entry = unique_table_columns(raw_parent);
            let canonical_parent = parent_entry
                .map(|(name, _)| name.to_owned())
                .or_else(|| unique_table_name(raw_parent).map(str::to_owned))
                .unwrap_or_else(|| raw_parent.clone());
            let ref_columns = if rows.iter().all(|row| row.parent_column.is_some()) {
                let parent_cols = parent_entry.map(|(_, cols)| cols).unwrap_or(&[]);
                rows.iter()
                    .filter_map(|row| row.parent_column.as_deref())
                    .map(|col| canonical_column(parent_cols, col))
                    .collect()
            } else if let Some((_, parent_cols)) = parent_entry {
                let mut pk_cols: Vec<&ColumnRow> =
                    parent_cols.iter().filter(|col| col.primary_key_position > 0).collect();
                pk_cols.sort_by_key(|col| col.primary_key_position);
                pk_cols.into_iter().map(|col| col.name.clone()).collect()
            } else {
                Vec::new()
            };
            for row in &mut rows {
                row.parent_table.clone_from(&canonical_parent);
            }
            out.push(project_foreign_key(&table, id, &rows, ref_columns));
        }
    }
    out
}

pub(crate) fn project_foreign_key(
    table: &str,
    id: u32,
    rows: &[ForeignKeyRow],
    ref_columns: Vec<String>,
) -> ForeignKey {
    let row = &rows[0];
    let delete_rule = match row.on_delete.as_str() {
        "CASCADE" | "SET NULL" | "SET DEFAULT" | "RESTRICT" => Some(row.on_delete.clone()),
        _ => None,
    };
    ForeignKey {
        name: foreign_key_name(table, id),
        schema: "main".into(),
        table: table.into(),
        columns: rows.iter().map(|row| row.column.clone()).collect(),
        ref_schema: "main".into(),
        ref_table: row.parent_table.clone(),
        ref_columns,
        delete_rule,
    }
}
