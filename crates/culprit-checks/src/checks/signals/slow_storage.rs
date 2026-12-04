//! The `slow-storage` check: Average read and write latency per database file since startup: sys.dm_io_virtual_file_stats, pg_stat_io (16+, with track_io_timing), performance_schema file I/O.

use super::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::FileScope;
use culprit_core::signals::FileReference;
use std::collections::BTreeSet;

pub fn slow_storage_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("slow-storage").expect("declared check ID"),
        title: t!("check.slow_storage.info.title"),
        category: Category::Configuration,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.slow_storage.info.description"),
    }
}

check!(
    SlowStorageCheck: slow_storage_info, select = roster,
    decide = slow_files, policy = admitted,
    render = slow_storage_finding,
    case<'s> = SlowFiles,
    evidence = &[Evidence::Pressure { signal: None, timed_files: true, complete: true }],
);

/// Large average requests need their size alongside their timing. The size does not identify the issuing workload.
pub(super) const BULK_IO_BYTES: f64 = 64.0 * 1024.0;

/// The files of one kind in one database, added up for the operation that matters for that kind: reads of data and
/// temporary files, writes of the log. Only measured storage operations enter this assessment.
pub(super) struct FileGroup<'a> {
    files: Vec<&'a FileIo>,
    database: Option<String>,
    kind: FileKind,
    write: bool,
    ops: f64,
    ms: f64,
    /// Bytes moved, when every file says.
    bytes: Option<f64>,
}

impl FileGroup<'_> {
    fn accepts(&self, file: &FileIo) -> bool {
        self.files.first().is_some_and(|first| crate::evidence::same_storage_population(first, file))
    }

    /// Average time per operation, weighted by operations across the files: one quiet file read in large chunks by a
    /// backup doesn't stand for the database's storage.
    fn avg_ms(&self) -> f64 {
        per_run(self.ms, self.ops)
    }

    /// Average bytes per operation, when known.
    fn avg_bytes(&self) -> Option<f64> {
        self.bytes.map(|b| per_run(b, self.ops))
    }

    fn bulk(&self) -> bool {
        self.avg_bytes().is_some_and(|b| b >= BULK_IO_BYTES)
    }
}

/// Every kind of file in every database whose operation-weighted average crosses its threshold over 1,000 operations.
/// A cache page, remote response or bookkeeping counter cannot be judged as a storage operation.
pub(super) fn slow_groups(files: &[FileIo]) -> Vec<FileGroup<'_>> {
    let mut groups: Vec<FileGroup<'_>> = Vec::new();
    for f in files {
        let write = match f.kind {
            FileKind::Data | FileKind::Temp => false,
            FileKind::Log => true,
            FileKind::Other => continue,
        };
        if !crate::evidence::timed_storage_operation(f) {
            continue;
        }
        let (ops, ms, bytes) =
            if write { (f.writes, f.write_ms, f.write_bytes) } else { (f.reads, f.read_ms, f.read_bytes) };
        // An operation nobody timed says nothing about its time.
        let Some(ms) = ms.filter(|ms| ms.is_finite() && *ms >= 0.0 && ops.is_finite() && ops > 0.0) else {
            continue;
        };
        let index = groups.iter().position(|group| group.accepts(f)).unwrap_or_else(|| {
            groups.push(FileGroup {
                files: Vec::new(),
                database: f.database.clone(),
                kind: f.kind,
                write,
                ops: 0.0,
                ms: 0.0,
                bytes: Some(0.0),
            });
            groups.len() - 1
        });
        let g = &mut groups[index];
        g.files.push(f);
        g.ops += ops;
        g.ms += ms;
        g.bytes = g.bytes.zip(bytes.filter(|value| value.is_finite() && *value >= 0.0)).map(|(a, b)| a + b);
    }
    groups.sort_by_key(|group| {
        let order = match group.kind {
            FileKind::Data => 0,
            FileKind::Temp => 1,
            FileKind::Log => 2,
            FileKind::Other => 3,
        };
        (order, group.database.clone())
    });
    groups
        .into_iter()
        .filter(|group| {
            group.ops.is_finite()
                && group.ms.is_finite()
                && group.ops >= crate::evidence::STORAGE_MIN_OPERATIONS
                && group.avg_ms() >= if group.write { 10.0 } else { 20.0 }
        })
        .collect()
}

/// What a group of files is called: by the database and kind where the engine says, else by the file.
#[derive(Clone)]
pub enum FileLabel {
    /// SQL Server's tempdb, by its name.
    Tempdb,
    /// A SQL Server database's log.
    Log(String),
    /// A SQL Server database's one data file: (database, file).
    DataFile(String, String),
    /// A SQL Server database's data files.
    DataFiles(String),
    /// PostgreSQL's WAL.
    Wal,
    /// PostgreSQL's temporary tables.
    TempTables,
    /// PostgreSQL's table and index files.
    TableFiles,
    /// The one file, by its name.
    File(String),
    /// Temporary files, log files or data files, by kind.
    Files(FileKind),
}

pub(super) fn file_label(access: EngineAccess, g: &FileGroup) -> FileLabel {
    use culprit_core::engines::StorageFileGrouping;
    let one = (g.files.len() == 1).then(|| g.files[0].name.clone());
    match (access.profile().storage_file_grouping(), g.kind, g.database.as_deref()) {
        (StorageFileGrouping::DatabaseFiles, _, Some("tempdb")) => FileLabel::Tempdb,
        (StorageFileGrouping::DatabaseFiles, FileKind::Log, Some(db)) => FileLabel::Log(db.into()),
        (StorageFileGrouping::DatabaseFiles, _, Some(db)) => match one {
            Some(name) => FileLabel::DataFile(db.into(), name),
            None => FileLabel::DataFiles(db.into()),
        },
        (StorageFileGrouping::ClusterFiles, FileKind::Log, _) => FileLabel::Wal,
        (StorageFileGrouping::ClusterFiles, FileKind::Temp, _) => FileLabel::TempTables,
        (StorageFileGrouping::ClusterFiles, _, _) => FileLabel::TableFiles,
        (StorageFileGrouping::DatabaseFiles | StorageFileGrouping::NamedFiles, kind, _) => match one {
            Some(name) => FileLabel::File(name),
            None => FileLabel::Files(kind),
        },
    }
}

/// The files as a finding's subject names them: a name, without the article a sentence gives them.
fn label_name(label: &FileLabel) -> String {
    match label {
        FileLabel::Tempdb => "tempdb".into(),
        FileLabel::Log(db) => t!("check.slow_storage.name.log", database = db),
        FileLabel::DataFile(db, name) => t!("check.slow_storage.name.data_file", database = db, file = name),
        FileLabel::DataFiles(db) => t!("check.slow_storage.name.data_files", database = db),
        FileLabel::Wal => t!("check.slow_storage.name.wal"),
        FileLabel::TempTables => t!("check.slow_storage.name.temp_tables"),
        FileLabel::TableFiles => t!("check.slow_storage.name.table_files"),
        FileLabel::File(name) => name.clone(),
        FileLabel::Files(FileKind::Temp) => t!("check.slow_storage.name.temp_files"),
        FileLabel::Files(FileKind::Log) => t!("check.slow_storage.name.log_files"),
        FileLabel::Files(_) => t!("check.slow_storage.name.files"),
    }
}

/// The files as a sentence says them ("Reads from the log files took ..."), with the article the language needs.
fn label_words(label: &FileLabel) -> String {
    match label {
        FileLabel::Tempdb => "tempdb".into(),
        FileLabel::Log(db) => t!("check.slow_storage.label.log", database = db),
        FileLabel::DataFile(db, name) => t!("check.slow_storage.label.data_file", database = db, file = name),
        FileLabel::DataFiles(db) => t!("check.slow_storage.label.data_files", database = db),
        FileLabel::Wal => t!("check.slow_storage.label.wal"),
        FileLabel::TempTables => t!("check.slow_storage.label.temp_tables"),
        FileLabel::TableFiles => t!("check.slow_storage.label.table_files"),
        FileLabel::File(name) => name.clone(),
        FileLabel::Files(FileKind::Temp) => t!("check.slow_storage.label.temp_files"),
        FileLabel::Files(FileKind::Log) => t!("check.slow_storage.label.log_files"),
        FileLabel::Files(_) => t!("check.slow_storage.label.files"),
    }
}

/// Where the server runs, as the fix for storage that answers slowly depends on it.
#[derive(Clone, Copy)]
pub enum StorageHost {
    /// Azure SQL Database: the service tier decides the latency and the I/O limits.
    AzureSqlDatabase,
    /// Managed Instance General Purpose keeps each file on a remote disk sized from the file.
    ManagedInstance,
    Volume,
}

/// The operation a group of files is judged on.
#[derive(Clone, Copy, PartialEq)]
pub enum Operation {
    Read,
    Write,
    /// Log writes that are flushes.
    Flush,
}

impl Operation {
    /// As the messages' `select` reads it.
    fn key(self) -> &'static str {
        match self {
            Operation::Read => "read",
            Operation::Write => "write",
            Operation::Flush => "flush",
        }
    }
}

/// One kind of file in one database whose average read (or log write) crosses its threshold over 1,000 operations.
pub struct SlowFiles {
    files: Vec<FileIo>,
    references: Vec<FileReference>,
    key: String,
    label: FileLabel,
    operation: Operation,
    avg_ms: f64,
    ops: f64,
    avg_bytes: Option<f64>,
    /// Mostly large reads (backups, CHECKDB, read-ahead), whose average overstates what queries see.
    bulk: bool,
    /// Not this database's own files: context, not graded.
    shared: bool,
    severity: Severity,
    host: StorageHost,
}

fn slow_files(snapshot: &Snapshot, access: EngineAccess) -> Vec<SlowFiles> {
    let Some(p) = snapshot.pressure.as_ref() else { return Vec::new() };
    let host = match snapshot.server.platform() {
        Some(culprit_core::Platform::AzureSqlDatabase) => StorageHost::AzureSqlDatabase,
        Some(culprit_core::Platform::AzureSqlManagedInstance) => StorageHost::ManagedInstance,
        _ => StorageHost::Volume,
    };
    slow_groups(&p.files)
        .into_iter()
        .filter_map(|g| {
            let write = g.write;
            let operation = if !write {
                Operation::Read
            } else if g.files.iter().all(|f| f.write_operation == Some(culprit_core::FileWriteOperation::Flush)) {
                Operation::Flush
            } else {
                Operation::Write
            };
            let references: Vec<_> = g.files.iter().map(|file| file.reference()).collect();
            let mut keys = references
                .iter()
                .map(culprit_core::signals::file_reference_key)
                .collect::<culprit_core::Result<Vec<_>>>()
                .ok()?;
            keys.sort();
            let key = culprit_core::telemetry::digest(keys.join("|").as_bytes());
            // Request size supplies context, not a workload identity or an elapsed query delay.
            let bulk = !write && g.bulk();
            let shared = g.files.iter().any(|file| {
                file.scope != Some(FileScope::Database)
                    || file.database.as_deref().is_none_or(|db| !db.eq_ignore_ascii_case(&snapshot.server.database))
            });
            let amount = g.files[0]
                .stats_reset
                .as_ref()
                .and_then(|at| counter_rate_per_day_since(snapshot, g.ms, &culprit_core::ResetMarker::At(at.clone())));
            // Historical/shared averages do not establish a current incident in this database. A slow read also
            // needs an amount behind it: a thousand old reads on a mostly idle database need no urgent warning.
            let severity = if bulk || shared || amount.is_none_or(|ms| ms < MEDIUM_MS_A_DAY) {
                Severity::Low
            } else {
                Severity::Medium
            };
            Some(SlowFiles {
                label: file_label(access, &g),
                files: g.files.iter().map(|f| (*f).clone()).collect(),
                references,
                key,
                operation,
                avg_ms: g.avg_ms(),
                ops: g.ops,
                avg_bytes: g.avg_bytes(),
                bulk,
                shared,
                severity,
                host,
            })
        })
        .collect()
}

fn slow_storage_finding(snapshot: &Snapshot, slow: SlowFiles) -> Finding {
    let words = words(snapshot, &slow);
    let mut finding = finding(
        "slow-storage",
        &slow.key,
        Category::Configuration,
        subject(SubjectKind::Database, words.subject_name.unwrap_or_default()),
    );
    finding.title = words.title;
    finding.summary = words.summary;
    finding.impact.set_label(words.impact_label);
    finding.fix = words.fix;
    finding.verify = words.verify;
    finding.caveats = words.caveats;
    finding.severity = slow.severity;
    severity_score(&mut finding);
    finding.confidence = Confidence::Medium;
    finding.metrics = storage_metrics(&slow);
    finding.facts.storage_files = slow.references;
    finding
}

fn words(snapshot: &Snapshot, slow: &SlowFiles) -> culprit_check_kit::Words {
    let label = label_words(&slow.label);
    let op = slow.operation.key();
    let mut words = culprit_check_kit::Words { subject_name: Some(label_name(&slow.label)), ..Default::default() };
    let avg = format::storage_latency(slow.avg_ms);
    words.title = if slow.bulk {
        t!(
            "check.slow_storage.title.bulk",
            label = &label,
            average = &avg,
            size = format::bytes(slow.avg_bytes.unwrap_or(0.0))
        )
    } else {
        t!("check.slow_storage.title.average", operation = op, label = &label, average = &avg)
    };
    let coverage = slow
        .files
        .iter()
        .map(|file| file.coverage(&snapshot.server.database))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join("; ");
    let period = t!("check.slow_storage.coverage", coverage = coverage);
    // The label starts with a database name: never capitalize it, lead with the operation instead.
    let mut summary = vec![t!(
        "check.slow_storage.summary.took",
        operation = op,
        label = &label,
        average = &avg,
        n = slow.ops,
        count = format::count(slow.ops),
        period = period
    )];
    if slow.bulk {
        summary.push(t!("check.slow_storage.summary.bulk", size = format::bytes(slow.avg_bytes.unwrap_or(0.0))));
    }
    words.summary = summary.join(" ");
    words.impact_label = t!("check.slow_storage.impact", average = &avg, operation = op);
    words.fix = Some(Fix {
        summary: match slow.host {
            StorageHost::AzureSqlDatabase => t!(
                "check.slow_storage.fix.azure_sql_database",
                waits = culprit_core::t!("core.dashboard.tile.waits"),
                now = culprit_core::t!("core.dashboard.tile.now")
            ),
            StorageHost::ManagedInstance => t!(
                "check.slow_storage.fix.managed_instance",
                waits = culprit_core::t!("core.dashboard.tile.waits"),
                now = culprit_core::t!("core.dashboard.tile.now")
            ),
            StorageHost::Volume => t!(
                "check.slow_storage.fix.volume",
                waits = culprit_core::t!("core.dashboard.tile.waits"),
                now = culprit_core::t!("core.dashboard.tile.now")
            ),
        },
        sql: None,
        cost: None,
    });
    words.verify = vec![t!("check.slow_storage.verify", operation = op)];
    words.caveats.push(t!("check.slow_storage.caveat.historical"));
    if slow.files.iter().any(|file| file.queued_read_ms.is_some() || file.queued_write_ms.is_some()) {
        words.caveats.push(t!("check.slow_storage.caveat.governance"));
    }
    if slow.shared {
        words.caveats.push(t!("check.slow_storage.caveat.shared"));
    }
    words
}

fn storage_metrics(slow: &SlowFiles) -> Vec<Metric> {
    let op = slow.operation.key();
    let mut metrics = vec![
        Metric::new(t!("check.slow_storage.metric.average", operation = op), slow.avg_ms, Unit::Ms),
        Metric::new(t!("check.slow_storage.metric.count", operation = op), slow.ops, Unit::Count),
        Metric::text(
            t!("check.slow_storage.metric.files", n = slow.files.len()),
            slow.files.iter().map(|f| f.name.clone()).collect::<Vec<_>>().join(", "),
        ),
    ];
    if let Some(b) = slow.avg_bytes.filter(|_| slow.operation == Operation::Read) {
        metrics.push(Metric::said(culprit_core::key!("check.slow_storage.metric.read_size"), b, Unit::Bytes));
    }
    for file in &slow.files {
        let details = file.recorded_details();
        if !details.is_empty() {
            metrics.push(
                Metric::text(t!("check.slow_storage.metric.native_file", file = &file.name), details.join(" "))
                    .keyed(culprit_core::key!("check.slow_storage.metric.native_file")),
            );
        }
    }
    metrics
}

#[cfg(test)]
mod tests;
