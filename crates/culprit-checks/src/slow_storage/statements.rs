//! Which statements needed the most of a storage that answered slowly. That's measured, and it shows who had a part in it.
//! Whether they asked for too much or the storage gave too little isn't measured.
use culprit_check_kit::{Scan, evidence::requirements::missing_workload_source, storage::STORAGE_MIN_OPERATIONS};
use culprit_model::{
    FileKind, LocalizedText, UtcInstant,
    finding::StatementStorage,
    resources::FileIo,
    t,
    workload::share::{StorageUse, StorageWork},
};

const MOST_NAMED: usize = 3;
/// Whoever needed less of what all listed statements needed is one of many.
const LEAST_SHARE: f64 = 0.1;
/// A server writes its log in blocks of at least this size.
const LOG_BLOCK_BYTES: f64 = 512.0;

pub(super) enum Statements {
    /// The one that needed the most comes first. `files_are_dated` is false if nobody knows since when the files have been
    /// counted.
    Named {
        needed: Vec<StatementStorage>,
        files_are_dated: bool,
    },
    Nobody(Reason),
}

/// Why nobody can be named.
pub(super) enum Reason {
    /// The reading has no statements. Its text says why, if the server gave a reason.
    NotRead(Option<LocalizedText>),
    /// The source of the statements doesn't have this number.
    NotMeasured {
        source: String,
    },
    OtherDatabase(String),
    /// The numbers of the statements can begin before those of the files.
    OtherTime,
    LittleUse,
}

/// What a source recorded of the statements.
struct Recorded<'a> {
    source: String,
    /// Since when.
    from: Option<&'a str>,
    /// Since when the server runs that counted the files.
    server_started_at: Option<&'a str>,
    /// Each with what it needed of the storage, if the source has that.
    statements: Vec<(&'a str, Option<f64>)>,
}

/// Whether statements can have used a storage that this reading shows as slow, in a way that a source of statements measures.
pub(super) fn can_be_named<'a>(mut files: impl Iterator<Item = &'a FileIo>) -> bool {
    files.any(|file| work_on(file.kind).is_some())
}

/// `None` if no source says how much of it a statement caused.
fn work_on(files: FileKind) -> Option<StorageWork> {
    match files {
        FileKind::Data => Some(StorageWork::PagesRead),
        FileKind::Log => Some(StorageWork::LogBytes),
        // What a statement read from storage isn't split into its tables and its temporary data.
        FileKind::Temp | FileKind::Other => None,
    }
}

/// `files` is any of the files, because what it says besides its name and counters holds for all of them.
pub(super) fn that_used(scan: &Scan<'_>, files: &FileIo) -> Statements {
    named(scan, files).unwrap_or_else(Statements::Nobody)
}

fn named(scan: &Scan<'_>, files: &FileIo) -> Result<Statements, Reason> {
    let server = scan.server();
    let work = work_on(files.kind);
    let Some(Recorded { source, from, server_started_at, statements }) = recorded(scan, work) else {
        // Another capture has the statements, so the server didn't refuse them.
        let refused = if scan.is_of_a_saved_capture() { None } else { missing_workload_source(server) };
        return Err(Reason::NotRead(refused));
    };
    let Some(work) = work.filter(|_| statements.is_empty() || statements.iter().any(|(_, own)| own.is_some())) else {
        return Err(Reason::NotMeasured { source });
    };
    // The report has the statements of one database.
    if files.database.as_ref().is_some_and(|database| !database.eq_ignore_ascii_case(&server.database)) {
        return Err(Reason::OtherDatabase(server.database.clone()));
    }
    // The counters of files never begin before the server started, so that's what is left if they have no date.
    let counted_from = files.stats_reset.as_deref().or(server_started_at);
    if !began_by(counted_from, from) {
        return Err(Reason::OtherTime);
    }
    let needed = most(statements.into_iter().filter_map(|(query, own)| Some((query, own?))).collect(), work);
    if needed.is_empty() {
        return Err(Reason::LittleUse);
    }
    Ok(Statements::Named { needed, files_are_dated: files.stats_reset.is_some() })
}

/// The scan's own statements, or those that another read beside it brought.
fn recorded<'s>(scan: &Scan<'s>, work: Option<StorageWork>) -> Option<Recorded<'s>> {
    let needed = |pages: Option<f64>, log: Option<f64>| {
        let own = match work? {
            StorageWork::PagesRead => pages,
            StorageWork::LogBytes => log,
        };
        own.filter(|own| own.is_finite() && *own >= 0.0)
    };
    let started_at = scan.server().started_at.as_deref();
    if let Some(workload) = scan.base().fields().workload.as_ref() {
        let statements = scan.application_queries().map(|(_, query)| {
            let log = query.costs.as_ref().and_then(|costs| costs.log_bytes);
            (query.id.as_str(), needed(query.physical_reads, log))
        });
        return Some(Recorded {
            source: workload.source_name(),
            from: workload.window_start.as_deref(),
            server_started_at: started_at,
            statements: statements.collect(),
        });
    }
    let beside = scan.statements_beside()?;
    let statements = beside.statements.iter().map(|one| (&*one.query, needed(one.physical_reads, one.log_bytes)));
    Some(Recorded {
        source: beside.source.clone(),
        from: Some(&beside.interval.from),
        server_started_at: started_at.or(beside.server_started_at.as_ref().map(UtcInstant::as_str)),
        statements: statements.collect(),
    })
}

/// Whether the files were already counted when the counting of the statements began. Both go on until the scan.
fn began_by(files: Option<&str>, statements: Option<&str>) -> bool {
    let at = |time: Option<&str>| time.and_then(|time| UtcInstant::parse(time).ok());
    at(files).zip(at(statements)).is_some_and(|(files, statements)| files <= statements)
}

fn most(mut all: Vec<(&str, f64)>, work: StorageWork) -> Vec<StatementStorage> {
    let listed: f64 = all.iter().map(|(_, own)| own).sum();
    let least = match work {
        StorageWork::PagesRead => STORAGE_MIN_OPERATIONS,
        StorageWork::LogBytes => STORAGE_MIN_OPERATIONS * LOG_BLOCK_BYTES,
    };
    all.retain(|(_, own)| *own >= least && *own >= listed * LEAST_SHARE);
    all.sort_by(|(_, one), (_, other)| other.total_cmp(one));
    let used = |own| StorageUse { work, own, listed };
    all.into_iter().take(MOST_NAMED).map(|(id, own)| StatementStorage { query: id.into(), used: used(own) }).collect()
}

impl Statements {
    /// `operation` is what the storage was slow at, as the messages select it.
    pub(super) fn caveat(&self, operation: &str) -> Option<String> {
        let reason = match self {
            Self::Named { files_are_dated: true, .. } => return None,
            Self::Named { files_are_dated: false, .. } => return Some(t!("check.slow_storage.statements.undated")),
            Self::Nobody(reason) => reason,
        };
        Some(match reason {
            Reason::NotRead(None) => t!("check.slow_storage.nobody.not_read"),
            Reason::NotRead(Some(reason)) => {
                t!("check.slow_storage.nobody.missing", reason = reason.message().render())
            }
            Reason::NotMeasured { source } => {
                t!("check.slow_storage.nobody.not_measured", source = source, operation = operation)
            }
            Reason::OtherDatabase(database) => t!("check.slow_storage.nobody.other_database", database = database),
            Reason::OtherTime => t!("check.slow_storage.nobody.other_time"),
            Reason::LittleUse => t!("check.slow_storage.nobody.little_use", operation = operation),
        })
    }
}

#[cfg(test)]
mod tests;
