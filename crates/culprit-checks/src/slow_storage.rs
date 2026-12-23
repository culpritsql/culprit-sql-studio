//! Assess observed storage operations in their native population and reset window.

use std::sync::LazyLock;

use std::collections::BTreeSet;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Verdict, Wording, Words,
    evidence::{MEDIUM_MS_A_DAY, requirements::Requirement},
    settings::counter_rate_per_day_since,
    storage::{STORAGE_MIN_OPERATIONS, same_storage_population, timed_storage_operation},
};
use culprit_model::{
    CheckId, FileKind, Fix, MetricKey, Platform, RedactionStamps, ResetMarker, Result, SensitiveKind, Severity,
    StorageFileGrouping, Unit,
    finding::{Category, Confidence, DashboardSignalSlot, FindingFacts, Subject, SubjectKind},
    format,
    i18n::{Message, recipe},
    key,
    resources::{FileIo, FileReference, FileScope, FileWriteOperation},
    t,
};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("slow-storage").expect("declared check ID"),
        Category::Configuration,
        &[Requirement::Pressure { signal: None, timed_files: true, complete: true }],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.slow_storage.info.title"),
            description: culprit_model::t!("check.slow_storage.info.description"),
        },
    );
    declaration.dashboard_slot = Some(DashboardSignalSlot::SlowStorage);
    declaration
});

pub struct SlowStorageDiagnosis;

impl Diagnosis for SlowStorageDiagnosis {
    type Case<'s> = SlowFiles;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(slow_files(scan).into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &SlowFiles) -> Verdict {
        Verdict {
            category: DECLARATION.category,
            severity: case.severity,
            confidence: Confidence::Medium,
            actionability: Default::default(),
        }
    }

    fn word(&self, _: &Wording<'_>, case: &SlowFiles) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(SlowStorageDiagnosis);

/// Large average requests need their size alongside their timing. The size does not identify the issuing workload.
const BULK_IO_BYTES: f64 = 64.0 * 1024.0;

/// The files of one kind in one database, added up for the operation that matters for that kind: reads of data and
/// temporary files, writes of the log. Only measured storage operations enter this assessment.
struct FileGroup<'a> {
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
    fn operation(&self) -> Operation {
        if !self.write {
            Operation::Read
        } else if self.files.iter().all(|f| f.write_operation == Some(FileWriteOperation::Flush)) {
            Operation::Flush
        } else {
            Operation::Write
        }
    }

    fn accepts(&self, file: &FileIo) -> bool {
        self.files.first().is_some_and(|first| same_storage_population(first, file))
    }

    /// Average time per operation, weighted by operations across the files: one quiet file read in large chunks by a
    /// backup doesn't stand for the database's storage.
    fn avg_ms(&self) -> f64 {
        self.ms / self.ops
    }

    /// Average bytes per operation, when known.
    fn avg_bytes(&self) -> Option<f64> {
        self.bytes.map(|b| b / self.ops)
    }

    fn bulk(&self) -> bool {
        self.avg_bytes().is_some_and(|b| b >= BULK_IO_BYTES)
    }
}

/// Every kind of file in every database whose operation-weighted average crosses its threshold over 1,000 operations.
/// A cache page, remote response or bookkeeping counter cannot be judged as a storage operation.
fn slow_groups(files: &[FileIo]) -> Vec<FileGroup<'_>> {
    let mut groups: Vec<FileGroup<'_>> = Vec::new();
    for f in files {
        let write = match f.kind {
            FileKind::Data | FileKind::Temp => false,
            FileKind::Log => true,
            FileKind::Other => continue,
        };
        // An operation nobody counted or timed says nothing about its time.
        if !timed_storage_operation(f) {
            continue;
        }
        let (ops, ms, bytes) =
            if write { (f.writes, f.write_ms, f.write_bytes) } else { (f.reads, f.read_ms, f.read_bytes) };
        let Some(ms) = ms else { continue };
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
                && group.ops >= STORAGE_MIN_OPERATIONS
                && group.avg_ms() >= if group.write { 10.0 } else { 20.0 }
        })
        .collect()
}

/// What a group of files is called: by the database and kind where the engine says, else by the file.
#[derive(Clone)]
enum FileLabel {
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

fn file_label(grouping: StorageFileGrouping, files: &[FileIo]) -> FileLabel {
    let first = &files[0];
    let one = (files.len() == 1).then(|| first.name.clone());
    match (grouping, first.kind, first.database.as_deref()) {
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
enum StorageHost {
    /// Azure SQL Database: the service tier decides the latency and the I/O limits.
    AzureSqlDatabase,
    /// Managed Instance General Purpose keeps each file on a remote disk sized from the file.
    ManagedInstance,
    Volume,
}

/// The operation a group of files is judged on.
#[derive(Clone, Copy, PartialEq)]
enum Operation {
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
    /// When the scan ran: dates read relative to it.
    taken_at: String,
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
    database: String,
}

fn slow_files(scan: &Scan<'_>) -> Vec<SlowFiles> {
    let Some(p) = scan.base().fields().pressure.as_ref() else { return Vec::new() };
    let server = scan.server();
    let host = match server.platform() {
        Some(Platform::AzureSqlDatabase) => StorageHost::AzureSqlDatabase,
        Some(Platform::AzureSqlManagedInstance) => StorageHost::ManagedInstance,
        _ => StorageHost::Volume,
    };
    let identities = scan.storage_identities();
    slow_groups(&p.files)
        .into_iter()
        .filter_map(|g| {
            let operation = g.operation();
            let references: Vec<_> = g.files.iter().map(|file| file.reference()).collect();
            let mut keys = references.iter().map(|file| identities.key(file)).collect::<Option<Vec<_>>>()?;
            keys.sort();
            let key = culprit_model::plan::digest(keys.join("|").as_bytes());
            // Request size supplies context, not a workload identity or an elapsed query delay.
            let bulk = !g.write && g.bulk();
            // Reads of an unknown size may be large ones too.
            let may_be_bulk = bulk || (!g.write && g.avg_bytes().is_none());
            let shared = g.files.iter().any(|file| {
                file.scope != Some(FileScope::Database)
                    || file.database.as_deref().is_none_or(|db| !db.eq_ignore_ascii_case(&server.database))
            });
            let amount = g.files[0].stats_reset.as_ref().and_then(|at| {
                counter_rate_per_day_since(g.ms, &ResetMarker::At(at.clone()), scan.taken_at().as_str())
            });
            // Historical/shared averages do not establish a current incident in this database. A slow read also
            // needs an amount behind it: a thousand old reads on a mostly idle database need no urgent warning.
            let severity = if may_be_bulk || shared || amount.is_none_or(|ms| ms < MEDIUM_MS_A_DAY) {
                Severity::Low
            } else {
                Severity::Medium
            };
            let files: Vec<_> = g.files.iter().map(|f| (*f).clone()).collect();
            Some(SlowFiles {
                taken_at: scan.taken_at().to_string(),
                label: file_label(scan.engine().spec().storage_file_grouping(), &files),
                database: server.database.clone(),
                files,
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

fn decision(case: SlowFiles) -> Decision<SlowFiles> {
    let facts = FindingFacts { storage_files: case.references.clone(), ..Default::default() };
    let evidence = Evidence { metrics: metric_evidence(&case), ..Default::default() };
    Decision {
        subject_key: case.key.clone(),
        subject: Subject { kind: SubjectKind::Database, name: String::new() },
        case,
        facts,
        evidence,
        rate_basis: Default::default(),
        tense: Default::default(),
    }
}

/// A stored finding may carry either the original references or the already
/// projected ones. Bind the complete group before rewording any label or period.
pub struct StorageEvidence<'a> {
    pub files: &'a [FileIo],
    pub database: &'a str,
    /// When the scan ran: dates read relative to it.
    pub taken_at: &'a str,
    pub grouping: StorageFileGrouping,
    pub stamps: &'a RedactionStamps,
}

/// What a shared copy says of a group of files, under the names the copy gives them.
pub(crate) struct Published {
    pub title: Message,
    pub summary: Message,
    pub subject_name: String,
    pub files: Vec<FileReference>,
}

impl StorageEvidence<'_> {
    pub(crate) fn published(&self, references: &[FileReference]) -> Option<Published> {
        let stamps = self.stamps.lookup();
        let database = stamps.mask(SensitiveKind::DatabaseName, self.database);
        for group in slow_groups(self.files) {
            if group.files.len() != references.len() {
                continue;
            }
            let Some(projected) =
                group.files.iter().map(|file| file.projected(self.database, &stamps)).collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            let public: Vec<_> = projected.iter().map(FileIo::reference).collect();
            if public != references
                && group.files.iter().zip(references).any(|(file, expected)| &file.reference() != expected)
            {
                continue;
            }
            let words = || {
                observation_words(
                    &file_label(self.grouping, &projected),
                    group.operation(),
                    group.avg_ms(),
                    group.ops,
                    group.avg_bytes().filter(|_| !group.write && group.bulk()),
                    Counted { files: &projected, database: &database, taken_at: self.taken_at },
                )
            };
            return Some(Published {
                title: recipe(|| words().title),
                summary: recipe(|| words().summary),
                subject_name: words().subject_name.unwrap_or_default(),
                files: public,
            });
        }
        None
    }
}

/// Where a group's counters come from: its files, the selected database and when the scan ran.
struct Counted<'a> {
    files: &'a [FileIo],
    database: &'a str,
    taken_at: &'a str,
}

impl Counted<'_> {
    /// Each distinct reach and period once ("this database, since Oct 1"), dates read relative to the scan.
    fn coverage(&self) -> String {
        self.files
            .iter()
            .map(|file| file.coverage(self.database, self.taken_at))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn observation_words(
    label: &FileLabel,
    operation: Operation,
    avg_ms: f64,
    ops: f64,
    bulk_size: Option<f64>,
    counted: Counted<'_>,
) -> Words {
    let mut words = Words { subject_name: Some(label_name(label)), ..Default::default() };
    let label = label_words(label);
    let op = operation.key();
    let avg = format::storage_latency(avg_ms);
    words.title = if let Some(size) = bulk_size {
        t!("check.slow_storage.title.bulk", label = &label, average = &avg, size = format::bytes(size))
    } else {
        t!("check.slow_storage.title.average", operation = op, label = &label, average = &avg)
    };
    let period = t!("check.slow_storage.coverage", coverage = counted.coverage());
    // The label starts with a database name: never capitalize it, lead with the operation instead.
    let mut summary = vec![t!(
        "check.slow_storage.summary.took",
        operation = op,
        label = &label,
        average = &avg,
        n = ops,
        count = format::count(ops),
        period = period
    )];
    if let Some(size) = bulk_size {
        summary.push(t!("check.slow_storage.summary.bulk", size = format::bytes(size)));
    }
    words.summary = summary.join(" ");
    words.impact_label = t!("check.slow_storage.impact", average = &avg, operation = op);
    words
}

fn words(slow: &SlowFiles) -> Words {
    let op = slow.operation.key();
    let mut words = observation_words(
        &slow.label,
        slow.operation,
        slow.avg_ms,
        slow.ops,
        slow.avg_bytes.filter(|_| slow.bulk),
        Counted { files: &slow.files, database: &slow.database, taken_at: &slow.taken_at },
    );
    words.fix = Some(Fix {
        summary: match slow.host {
            StorageHost::AzureSqlDatabase => t!(
                "check.slow_storage.fix.azure_sql_database",
                waits = t!("core.dashboard.tile.waits"),
                now = t!("core.dashboard.tile.now")
            ),
            StorageHost::ManagedInstance => t!(
                "check.slow_storage.fix.managed_instance",
                waits = t!("core.dashboard.tile.waits"),
                now = t!("core.dashboard.tile.now")
            ),
            StorageHost::Volume => t!(
                "check.slow_storage.fix.volume",
                waits = t!("core.dashboard.tile.waits"),
                now = t!("core.dashboard.tile.now")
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
    words.metric_labels = vec![
        t!("check.slow_storage.metric.average", operation = op),
        t!("check.slow_storage.metric.count", operation = op),
        t!("check.slow_storage.metric.files", n = slow.files.len()),
    ];
    words.metric_texts = vec![None; words.metric_labels.len()];
    if slow.avg_bytes.is_some() && slow.operation == Operation::Read {
        words.metric_labels.push(t!("check.slow_storage.metric.read_size"));
        words.metric_texts.push(None);
    }
    for file in slow.files.iter().filter(|file| file.has_recorded_details()) {
        words.metric_labels.push(t!("check.slow_storage.metric.native_file", file = &file.name));
        words.metric_texts.push(Some(file.recorded_details().join(" ")));
    }
    words
}

fn metric_evidence(slow: &SlowFiles) -> Vec<MetricEvidence> {
    let number = |value, unit, key| MetricEvidence { key, value: MetricValue::Number { value, unit } };
    let text = |value, key| MetricEvidence { key, value: MetricValue::Text(value) };
    let mut metrics = vec![
        number(slow.avg_ms, Unit::Ms, None),
        number(slow.ops, Unit::Count, None),
        text(slow.files.iter().map(|file| file.name.as_str()).collect::<Vec<_>>().join(", "), None),
    ];
    if let Some(bytes) = slow.avg_bytes.filter(|_| slow.operation == Operation::Read) {
        metrics.push(number(
            bytes,
            Unit::Bytes,
            Some(MetricKey::parse(key!("check.slow_storage.metric.read_size")).expect("declared metric key")),
        ));
    }
    for _ in slow.files.iter().filter(|file| file.has_recorded_details()) {
        metrics.push(text(
            String::new(),
            Some(MetricKey::parse(key!("check.slow_storage.metric.native_file")).expect("declared metric key")),
        ));
    }
    metrics
}

#[cfg(test)]
mod tests;
