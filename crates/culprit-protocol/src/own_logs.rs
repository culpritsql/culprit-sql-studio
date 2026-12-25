//! What an engine reads out of a log file that a person supplies.
//!
//! The host opens the file, keeps to the limits, holds the checksum and the clock, and builds the report. The engine
//! names the formats that it can read and decodes their records. A supplied file proves neither which server wrote it
//! nor that its log is complete.

use culprit_model::{
    events::ChangeEvent,
    native_failures::NativeFailureBatch,
    plan::{ImportedEventDeadlock, ImportedEventLocation, NativeLogIssue, NativeLogLimits, NativeLogProblem},
};

/// An engine's facts that can hold the failures of a supplied log. `Job` is how the host refers to a job.
pub trait OwnLogs<Job: 'static>: Sized {
    /// One record that tells of a failure.
    type Row: 'static;
    const FORMATS: &'static [LogFormat<Self::Row, Job>];

    fn of_supplied(failures: NativeFailureBatch<Self::Row>) -> Self;
}

/// One format of an engine's log, and how the engine reads it.
pub struct LogFormat<Row, Job> {
    pub names: LogNames,
    pub read: fn(&SuppliedLog<'_>) -> LogRecords<Vec<Row>, Job>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogNames {
    /// The name in a saved analysis.
    pub format: &'static str,
    /// What a person types to choose it.
    pub option: &'static str,
    /// The file extension that stands for this format and no other. Without one, a person has to choose the format.
    pub extension: Option<&'static str>,
    /// The source that the evidence names.
    pub source: &'static str,
}

/// What the host read of the file.
pub struct SuppliedLog<'a> {
    pub bytes: &'a [u8],
    pub limits: NativeLogLimits,
    /// `bytes` is the whole file. Otherwise its last record may be cut off.
    pub complete: bool,
    /// The checksum of `bytes`.
    pub artifact: &'a str,
}

pub struct LogRecords<Rows, Job> {
    pub rows: Rows,
    pub issues: Vec<NativeLogIssue>,
    /// Why the engine didn't read on.
    pub stopped: Option<NativeLogProblem>,
    pub records_examined: u32,
    pub non_failure_records: u32,
    /// `None` for a log that isn't a list of events, and for a file that the engine couldn't read at all.
    pub events: Option<LogEvents<Job>>,
}

/// Where the events of a file stand in time and in the file, and the deadlocks among them.
pub struct LogEvents<Job> {
    pub timeline: Vec<ChangeEvent<Job>>,
    /// Events whose own clock doesn't say when they happened in UTC.
    pub unplaced_positions: Vec<u32>,
    pub deadlocks: Vec<ImportedEventDeadlock>,
    pub locations: Vec<ImportedEventLocation>,
}

impl<Row, Job> LogRecords<Vec<Row>, Job> {
    /// The engine couldn't read the file as this format.
    pub fn unread(problem: NativeLogProblem) -> Self {
        Self {
            rows: vec![],
            issues: vec![],
            stopped: Some(problem),
            records_examined: 0,
            non_failure_records: 0,
            events: None,
        }
    }
}

impl<Rows, Job> LogRecords<Rows, Job> {
    pub fn map<T>(self, rows: impl FnOnce(Rows) -> T) -> LogRecords<T, Job> {
        LogRecords {
            rows: rows(self.rows),
            issues: self.issues,
            stopped: self.stopped,
            records_examined: self.records_examined,
            non_failure_records: self.non_failure_records,
            events: self.events,
        }
    }
}
