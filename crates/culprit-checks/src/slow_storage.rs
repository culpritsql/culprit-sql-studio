//! Assess observed storage operations in their native population and reset window.

mod statements;

use statements::Statements;
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, Judges, MetricEvidence, MetricValue, Scan, SharedCheck,
    Verdict, Wording, Words,
    evidence::{MEDIUM_MS_A_DAY, requirements::Requirement},
    settings::counter_rate_per_day_since,
    storage::{STORAGE_MIN_OPERATIONS, storage_subject, timed_storage_operation},
};
use culprit_model::{
    FileKind, Fix, MetricKey, Platform, ResetMarker, Result, Severity, StorageFileGrouping, Unit,
    finding::{Category, Confidence, DashboardSignalSlot, FindingFacts, Subject, SubjectKind},
    format, key,
    resources::{FileIo, FileReference, FileScope, FileWriteOperation, Pressure},
    t,
};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::SlowStorage,
        Category::Configuration,
        culprit_check_kit::who::STORAGE,
        &[Requirement::Pressure { signal: None, timed_files: true, complete: true }],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.slow_storage.info.title"),
            description: culprit_model::t!("check.slow_storage.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.dashboard_slot = Some(DashboardSignalSlot::SlowStorage);
    declaration.judges = Judges::WholeServerToo;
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

/// Whether a storage in this reading was slow and a history of the statements can say who used it. Only then somebody has
/// to look for such a history.
pub fn asks_for_statements(pressure: &Pressure) -> bool {
    statements::can_be_named(slow_groups(pressure).iter().map(|group| group.sample))
}

/// Large average requests need their size alongside their timing. The size does not identify the issuing workload.
const BULK_IO_BYTES: f64 = 64.0 * 1024.0;

/// The files of one kind in one database, added up for the operation that matters for that kind: reads of data and
/// temporary files, writes of the log. Only measured storage operations enter this assessment.
struct FileGroup<'a> {
    /// Any of the rows: what it says besides its name and counters holds for all of them.
    sample: &'a FileIo,
    /// The files that the scan lists.
    files: Vec<&'a FileIo>,
    /// How many others there are.
    unlisted: u32,
    /// Part of a file's time was spent waiting in the server's own I/O queue.
    queued: bool,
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
        } else if self.sample.write_operation == Some(FileWriteOperation::Flush) {
            Operation::Flush
        } else {
            Operation::Write
        }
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
fn slow_groups(pressure: &Pressure) -> Vec<FileGroup<'_>> {
    let mut groups: Vec<FileGroup<'_>> = Vec::new();
    let listed = pressure.files.iter().map(|file| (file, Some(file), 0));
    let others = pressure.unlisted_files.iter().map(|others| (&others.total, None, others.files));
    for (f, listed, unlisted) in listed.chain(others) {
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
        let index = groups.iter().position(|group| group.sample.same_population(f)).unwrap_or_else(|| {
            groups.push(FileGroup {
                sample: f,
                files: Vec::new(),
                unlisted: 0,
                queued: false,
                write,
                ops: 0.0,
                ms: 0.0,
                bytes: Some(0.0),
            });
            groups.len() - 1
        });
        let g = &mut groups[index];
        g.files.extend(listed);
        g.unlisted += unlisted;
        g.queued |= f.queued_read_ms.is_some() || f.queued_write_ms.is_some();
        g.ops += ops;
        g.ms += ms;
        g.bytes = g.bytes.zip(bytes.filter(|value| value.is_finite() && *value >= 0.0)).map(|(a, b)| a + b);
    }
    groups.sort_by_key(|group| {
        let order = match group.sample.kind {
            FileKind::Data => 0,
            FileKind::Temp => 1,
            FileKind::Log => 2,
            FileKind::Other => 3,
        };
        (order, group.sample.database.clone())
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
    /// All disks of the server together.
    LocalDisks,
    /// The one file, by its name.
    File(String),
    /// Temporary files, log files or data files, by kind.
    Files(FileKind),
}

fn file_label(grouping: StorageFileGrouping, group: &FileGroup<'_>) -> FileLabel {
    let one = match group.files.as_slice() {
        [file] if group.unlisted == 0 => Some(file.name.clone()),
        _ => None,
    };
    match (grouping, group.sample.kind, group.sample.database.as_deref()) {
        (StorageFileGrouping::DatabaseFiles, _, Some("tempdb")) => FileLabel::Tempdb,
        (StorageFileGrouping::DatabaseFiles, FileKind::Log, Some(db)) => FileLabel::Log(db.into()),
        (StorageFileGrouping::DatabaseFiles, _, Some(db)) => match one {
            Some(name) => FileLabel::DataFile(db.into(), name),
            None => FileLabel::DataFiles(db.into()),
        },
        (StorageFileGrouping::ClusterFiles, FileKind::Log, _) => FileLabel::Wal,
        (StorageFileGrouping::ClusterFiles, FileKind::Temp, _) => FileLabel::TempTables,
        (StorageFileGrouping::ClusterFiles, _, _) => FileLabel::TableFiles,
        (StorageFileGrouping::LocalDisks, _, _) => FileLabel::LocalDisks,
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
        FileLabel::LocalDisks => t!("check.slow_storage.name.local_disks"),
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
        FileLabel::LocalDisks => t!("check.slow_storage.label.local_disks"),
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
    /// Any row of the group: which files its counters cover, and since when.
    sample: FileIo,
    /// The database that was scanned, and when: the coverage reads relative to them.
    database: String,
    taken_at: String,
    /// The files that the scan lists.
    files: Vec<FileIo>,
    /// How many others there are.
    unlisted: u32,
    queued: bool,
    references: Vec<FileReference>,
    key: String,
    label: FileLabel,
    operation: Operation,
    avg_ms: f64,
    ops: f64,
    ms: f64,
    avg_bytes: Option<f64>,
    /// Mostly large reads (backups, CHECKDB, read-ahead), whose average overstates what queries see.
    bulk: bool,
    /// Not this database's own files: context, not graded.
    shared: bool,
    severity: Severity,
    host: StorageHost,
    /// Who needed the most of this storage.
    statements: Statements,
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
    let mut cases: Vec<SlowFiles> = Vec::new();
    for g in slow_groups(p) {
        let Some(key) = storage_subject(g.sample, identities) else { continue };
        // Request size supplies context, not a workload identity or an elapsed query delay.
        let bulk = !g.write && g.bulk();
        // Reads of an unknown size may be large ones too.
        let may_be_bulk = bulk || (!g.write && g.avg_bytes().is_none());
        let of_this_database = g.sample.scope == Some(FileScope::Database)
            && g.sample.database.as_deref().is_some_and(|db| db.eq_ignore_ascii_case(&server.database));
        let shared = scan.whole_server().is_none() && !of_this_database;
        let amount =
            g.sample.stats_reset.as_ref().and_then(|at| {
                counter_rate_per_day_since(g.ms, &ResetMarker::At(at.clone()), scan.taken_at().as_str())
            });
        // Historical/shared averages do not establish a current incident in this database. A slow read also
        // needs an amount behind it: a thousand old reads on a mostly idle database need no urgent warning.
        let severity = if may_be_bulk || shared || amount.is_none_or(|ms| ms < MEDIUM_MS_A_DAY) {
            Severity::Low
        } else {
            Severity::Medium
        };
        let case = SlowFiles {
            sample: g.sample.clone(),
            database: server.database.clone(),
            taken_at: scan.taken_at().to_string(),
            label: file_label(scan.engine().spec().storage_file_grouping(), &g),
            references: g.files.iter().map(|file| file.reference()).collect(),
            files: g.files.iter().map(|file| (*file).clone()).collect(),
            unlisted: g.unlisted,
            queued: g.queued,
            key,
            operation: g.operation(),
            avg_ms: g.avg_ms(),
            ops: g.ops,
            ms: g.ms,
            avg_bytes: g.avg_bytes(),
            bulk,
            shared,
            severity,
            host,
            statements: statements::that_used(scan, g.sample),
        };
        // Counters that started over at different times can't be added up. The files are still one subject, and the
        // counters with the most time speak for it.
        match cases.iter_mut().find(|other| other.key == case.key) {
            Some(other) if other.ms < case.ms => *other = case,
            Some(_) => {}
            None => cases.push(case),
        }
    }
    cases
}

fn decision(case: SlowFiles) -> Decision<SlowFiles> {
    let used_storage = match &case.statements {
        Statements::Named { needed, .. } => needed.clone(),
        Statements::Nobody(_) => Vec::new(),
    };
    let facts = FindingFacts { storage_files: case.references.clone(), used_storage, ..Default::default() };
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

fn observation_words(
    label: &FileLabel,
    operation: Operation,
    avg_ms: f64,
    ops: f64,
    bulk_size: Option<f64>,
    coverage: &str,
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
    let period = t!("check.slow_storage.coverage", coverage = coverage);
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
        &slow.sample.coverage(&slow.database, &slow.taken_at),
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
    if slow.queued {
        words.caveats.push(t!("check.slow_storage.caveat.governance"));
    }
    if slow.shared {
        words.caveats.push(t!("check.slow_storage.caveat.shared"));
    }
    words.caveats.extend(slow.statements.caveat(op));
    words.metric_labels = vec![
        t!("check.slow_storage.metric.average", operation = op),
        t!("check.slow_storage.metric.count", operation = op),
    ];
    if !slow.files.is_empty() {
        words.metric_labels.push(t!("check.slow_storage.metric.files", n = slow.files.len()));
    }
    if slow.unlisted > 0 {
        words.metric_labels.push(t!("check.slow_storage.metric.more_files", n = slow.unlisted));
    }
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

fn file_names(files: &[FileIo]) -> String {
    files.iter().map(|file| file.name.as_str()).collect::<Vec<_>>().join(", ")
}

fn metric_evidence(slow: &SlowFiles) -> Vec<MetricEvidence> {
    let number = |value, unit, key| MetricEvidence { key, value: MetricValue::Number { value, unit } };
    let mut metrics = vec![number(slow.avg_ms, Unit::Ms, None), number(slow.ops, Unit::Count, None)];
    if !slow.files.is_empty() {
        metrics.push(MetricEvidence { key: None, value: MetricValue::Name(file_names(&slow.files)) });
    }
    if slow.unlisted > 0 {
        metrics.push(number(f64::from(slow.unlisted), Unit::Count, None));
    }
    if let Some(bytes) = slow.avg_bytes.filter(|_| slow.operation == Operation::Read) {
        metrics.push(number(
            bytes,
            Unit::Bytes,
            Some(MetricKey::parse(key!("check.slow_storage.metric.read_size")).expect("declared metric key")),
        ));
    }
    for _ in slow.files.iter().filter(|file| file.has_recorded_details()) {
        metrics.push(MetricEvidence {
            key: Some(MetricKey::parse(key!("check.slow_storage.metric.native_file")).expect("declared metric key")),
            value: MetricValue::Text(String::new()),
        });
    }
    metrics
}

#[cfg(test)]
mod tests;
