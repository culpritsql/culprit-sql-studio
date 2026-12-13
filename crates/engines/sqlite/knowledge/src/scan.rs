//! Assemble a portable scan and the native sample from one held read-only file session.
use culprit_model::catalog::options;
use std::collections::{BTreeMap, HashMap, HashSet};

use culprit_model::{
    Capability, Counter, Coverage, DatabaseIdentity, DatabaseLocation, Error, Result, ServerInfo, UtcInstant,
    catalog::{ColumnInfo, ForeignKey, IndexStat, Setting, TableStat},
    i18n::Message,
    snapshot::{Environment, SnapshotBase, SnapshotBaseFields},
    snapshot_options::SnapshotOptions,
};

use crate::{
    ID,
    catalog::{self, ColumnRow, ForeignKeyRow, IndexOrigin, IndexRow, ObjectKind, SchemaRow, optional, value},
    file::{self, CLOCK_SQL, DBSTAT, DBSTAT_PROBE, FilePragma, JournalMode, PragmaValue, full_file_budget_ms},
    invalid,
    reads::{CATALOG_SOURCE, SETTINGS_SOURCE, SIZES_SOURCE, STAT_SOURCE, STATISTICS_SOURCE, WAL_SOURCE},
    session::{NativeRow, Session},
};

pub trait ScanSession: Session {
    fn read_whole_file(&mut self, sql: &str, budget_ms: u32) -> std::result::Result<Vec<NativeRow>, Message>;
    fn wal_bytes(&self) -> Result<Counter>;
}

/// Only SQLite Knowledge constructs this settled value. The host supplies the saved format and union tag.
pub struct SqliteAcquisition {
    base: SnapshotBase,
    wal: Option<file::SqliteFileHealth>,
}

impl SqliteAcquisition {
    pub fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub fn into_parts(self) -> (SnapshotBase, Option<file::SqliteFileHealth>) {
        (self.base, self.wal)
    }

    pub fn with_requested_coverage(mut self, options: &SnapshotOptions, engine_label: &str) -> Result<Self> {
        let mut coverage = Coverage::default();
        if options.collect_shared_resources {
            coverage.shared_resource_details_unavailable_in(engine_label);
        }
        if options.collect_request_memory {
            coverage.request_memory_unavailable_in(engine_label);
        }
        self.base = SnapshotBase::assemble(self.base.into_fields(), coverage)?;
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
    scalar(session, &key.sql())
}

fn database_bytes(session: &mut impl Session) -> Option<Counter> {
    let mut count = |key: FilePragma| {
        let PragmaValue::Count(count) = key.parse(&pragma(session, key).ok()?).ok()? else { return None };
        Some(count.get())
    };
    count(FilePragma::PageCount)?.checked_mul(count(FilePragma::PageSize)?).map(Counter::new)
}

fn whole_file_budget(session: &mut impl Session) -> std::result::Result<u32, Message> {
    if session.query(DBSTAT_PROBE, &[]).is_err() {
        return full_file_budget_ms(false, None, JournalMode::Delete);
    }
    let Some(bytes) = database_bytes(session) else {
        return full_file_budget_ms(true, None, JournalMode::Delete);
    };
    let mode = pragma(session, FilePragma::JournalMode)
        .ok()
        .and_then(|mode| JournalMode::parse(&mode).ok())
        .unwrap_or(JournalMode::Delete);
    full_file_budget_ms(true, Some(bytes), mode)
}

fn server_info(session: &mut impl Session, database: String) -> ServerInfo {
    ServerInfo {
        engine: ID,
        product: "SQLite".into(),
        version: scalar(session, file::VERSION_SQL).unwrap_or_default(),
        edition: None,
        cloud: None,
        platform: None,
        database,
        database_size_bytes: database_bytes(session).map(|bytes| bytes.get() as f64),
        started_at: None,
        read_only_session: true,
        capabilities: Vec::new(),
        missing: Vec::new(),
    }
}

pub fn probe(session: &mut impl Session, database: String) -> ServerInfo {
    let mut coverage = Coverage::default();
    let stat1 = coverage.read(&STATISTICS_SOURCE, catalog::exists(session, STAT_SOURCE));
    record_capabilities(&mut coverage, stat1.unwrap_or(false), whole_file_budget(session).map(|_| ()));
    let (have, missing, _) = coverage.finish();
    ServerInfo { capabilities: have, missing, ..server_info(session, database) }
}

pub fn acquire(
    session: &mut impl ScanSession,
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
    let (sizes, measured_rows, whole) = match whole_file_budget(session).and_then(|budget| {
        let rows = session.read_whole_file(DBSTAT, budget)?;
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
                    indexes.insert(index);
                }
                let count = stat.estimates[0].get() as f64;
                let estimate = rows.entry(stat.table).or_insert(count);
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
    rows.extend(measured_rows);

    let mut tables = Vec::new();
    let mut indexes = Vec::new();
    let mut columns = Vec::new();
    let mut keys = Vec::new();
    let definitions: HashMap<_, _> = objects
        .iter()
        .filter_map(|row| (row.kind == ObjectKind::Index).then_some((row.name.as_str(), row.definition.as_deref()?)))
        .collect();
    for row in objects.iter().filter(|row| row.kind == ObjectKind::Table) {
        let name = &row.name;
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
        let mut index_bytes = 0.0;
        if !row.virtual_table {
            for index in catalog::indexes(session, name)? {
                let sql = definitions.get(index.name.as_str()).copied();
                let bytes = sizes.get(&index.name).copied();
                let mut projected = project_index(index, row.without_rowid.unwrap_or(false), sql, bytes);
                projected.has_statistics = analyzed_indexes.as_ref().map(|names| names.contains(&projected.name));
                index_bytes += projected.size_bytes.unwrap_or_default();
                indexes.push(projected);
            }
        }
        tables.push(table(row, rows.get(name).copied(), sizes.get(name).copied(), index_bytes, has_pk));
        for column in table_columns.into_iter().filter(|column| column.hidden != 1) {
            columns.push(project_column(column)?);
        }
        if !row.virtual_table {
            keys.extend(foreign_keys(session, name)?);
        }
    }
    if let Err(error) = attach_triggers(session, &mut tables) {
        coverage.source_failed(&CATALOG_SOURCE, &error);
    }

    let settings: Vec<_> = FilePragma::ALL
        .into_iter()
        .filter_map(|key| {
            pragma(session, key).ok().map(|value| Setting {
                name: key.name().into(),
                value,
                default_value: None,
                scope: "file".into(),
            })
        })
        .collect();
    if settings.len() == FilePragma::ALL.len() {
        coverage.completed(&SETTINGS_SOURCE, settings.len());
    } else {
        coverage.partial(&SETTINGS_SOURCE, pragmas_partial());
    }
    let server = server_info(session, database.clone());
    let wal =
        match pragma(session, FilePragma::JournalMode).ok().as_deref().and_then(|mode| JournalMode::parse(mode).ok()) {
            Some(JournalMode::Wal) => Some(file::SqliteFileHealth {
                wal_bytes: coverage.read(&WAL_SOURCE, session.wal_bytes()).map(|bytes| bytes.get() as f64),
                before: None,
            }),
            _ if settings.iter().any(|setting| setting.name == FilePragma::JournalMode.name()) => {
                coverage.not_applicable(&WAL_SOURCE, culprit_model::message!("provider.sqlite.wal.not_wal"));
                None
            }
            _ => {
                coverage.source_failed(&WAL_SOURCE, &Error::internal(journal_mode_unknown()));
                None
            }
        };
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
        },
        coverage,
    )?;
    Ok(SqliteAcquisition { base, wal })
}

type ObjectMeasurements = (HashMap<String, f64>, HashMap<String, f64>);

fn object_sizes(objects: &[SchemaRow], rows: &[NativeRow]) -> Result<ObjectMeasurements> {
    let without_rowid: HashSet<_> =
        objects.iter().filter(|row| row.without_rowid == Some(true)).map(|row| row.name.as_str()).collect();
    let mut measured = HashMap::new();
    let mut counts = HashMap::new();
    for row in rows {
        let name = value(row, 0)?;
        let bytes = catalog::field::<u64>(row, 1)? as f64;
        let count = catalog::field::<u64>(row, if without_rowid.contains(name) { 3 } else { 2 })? as f64;
        measured.insert(name.into(), bytes);
        counts.insert(name.into(), count);
    }
    Ok((measured, counts))
}

fn attach_triggers(session: &mut impl Session, tables: &mut [TableStat]) -> Result<()> {
    let rows = session.query(catalog::TRIGGERS, &[])?;
    for row in rows {
        let (name, tbl, sql) = (value(&row, 0)?, value(&row, 1)?, optional(&row, 2)?);
        let event_words: Vec<String> = sql
            .map(|s| {
                let u = s.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_uppercase();
                let before_on = u.rfind(" ON ").map_or(u.as_str(), |i| &u[..i]);
                let after_timing: String = [" INSTEAD OF ", " BEFORE ", " AFTER "]
                    .into_iter()
                    .find_map(|kw| before_on.find(kw).map(|i| before_on[i + kw.len()..].to_string()))
                    .unwrap_or_else(|| {
                        let words: Vec<&str> = before_on.split_whitespace().collect();
                        if let Some(trig_idx) = words.iter().position(|w| *w == "TRIGGER") {
                            let mut start = trig_idx + 1;
                            if words.get(start..start + 3) == Some(&["IF", "NOT", "EXISTS"]) {
                                start += 3;
                            }
                            start = (start + 1).min(words.len());
                            return words[start..].join(" ");
                        }
                        before_on.to_string()
                    });
                let without_of = after_timing.split(" OF ").next().unwrap_or(&after_timing);
                without_of.split_whitespace().map(str::to_string).collect()
            })
            .unwrap_or_default();
        let mut events = String::new();
        if event_words.iter().any(|w| w == "INSERT") {
            events.push('I');
        }
        if event_words.iter().any(|w| w == "DELETE") {
            events.push('D');
        }
        if event_words.iter().any(|w| w == "UPDATE") {
            events.push('U');
        }
        if !events.is_empty()
            && let Some(t) = tables.iter_mut().find(|t| t.name.eq_ignore_ascii_case(tbl))
        {
            t.storage
                .get_or_insert_with(culprit_model::catalog::TableStorage::default)
                .options
                .push(options::trigger(name, &events));
        }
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
        coverage.lacking(
            Capability::Statistics,
            culprit_model::message!("provider.sqlite.capability.no_statistics"),
            Some("ANALYZE;".into()),
        );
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

pub(crate) fn table(t: &SchemaRow, rows: Option<f64>, data: Option<f64>, index_bytes: f64, has_pk: bool) -> TableStat {
    TableStat {
        schema: "main".into(),
        name: t.name.clone(),
        kind: Some(if t.virtual_table { "virtual" } else { "table" }.into()),
        definition: t.definition.clone(),
        rows,
        total_bytes: data.map(|d| d + index_bytes),
        data_bytes: data,
        index_bytes: data.map(|_| index_bytes),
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
        schema: "main".into(),
        table: row.table,
        name: name.clone(),
        kind: "BTREE".into(),
        columns,
        include: Vec::new(),
        filter,
        is_unique: row.unique,
        is_primary_key: primary,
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

fn foreign_keys(session: &mut impl Session, table: &str) -> Result<Vec<ForeignKey>> {
    let mut groups: BTreeMap<u32, Vec<ForeignKeyRow>> = BTreeMap::new();
    for row in catalog::foreign_keys(session, table)? {
        groups.entry(row.id).or_default().push(row);
    }
    groups
        .into_iter()
        .map(|(id, rows)| {
            let row = &rows[0];
            let ref_columns = if rows.iter().all(|row| row.parent_column.is_some()) {
                rows.iter().filter_map(|row| row.parent_column.clone()).collect()
            } else {
                catalog::columns(session, &row.parent_table)?
                    .into_iter()
                    .filter(|column| column.primary_key_position > 0)
                    .map(|column| column.name)
                    .collect()
            };
            Ok(project_foreign_key(table, id, &rows, ref_columns))
        })
        .collect()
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
        name: format!("{table}_fk_{id}"),
        schema: "main".into(),
        table: table.into(),
        columns: rows.iter().map(|row| row.column.clone()).collect(),
        ref_schema: "main".into(),
        ref_table: row.parent_table.clone(),
        ref_columns,
        delete_rule,
    }
}
