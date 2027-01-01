//! What an engine reads out of its log files.
//!
//! The host opens the file, keeps to the limits, holds the checksum and the clock, and builds the report. The engine
//! names the formats that it can read and decodes their records. A file that a person supplies proves neither which
//! server wrote it nor that its log is complete. A collector that follows a log knows its server and reads one page
//! after the other.

use crate::own_failures::OwnFailures;
use culprit_model::{
    AdviceDisclosure, Result,
    coverage::UnreadFiles,
    events::ChangeEvent,
    plan::{ImportedEventDeadlock, ImportedEventLocation, NativeLogIssue, NativeLogLimits, NativeLogProblem},
};

/// An engine whose failures can also come from a log file. `Job` is how the host refers to a job.
pub trait OwnLogs<Job: 'static>: OwnFailures + 'static {
    const FORMATS: &'static [LogFormat<Self, Job>];

    /// Prepare the failures of a log file for a reader without a connection to the server that wrote it. `false` if this
    /// fact is something else, or a server's own list of failures.
    fn share_log_file(&mut self, disclosure: AdviceDisclosure) -> bool;
}

/// How a collector follows a log that the server still writes.
pub struct Follow<Own> {
    pub next: fn(&LogPage<'_>) -> Result<PageRows<Own>>,
    /// The time of the first record, as the file has it. The files of one server come in the order of these times. `None`
    /// for a file that doesn't begin like a log of this format.
    pub began: fn(&[u8]) -> Option<&str>,
    pub end_of_record: EndOfRecord,
}

/// Where the record ends to which these bytes belong, whatever is in it. `None` if they aren't its last ones. The flag is
/// `false` for the first bytes of a record, and stays what it is for the next ones.
pub type EndOfRecord = fn(&[u8], &mut bool) -> Option<usize>;

/// One format of an engine's log, and how the engine reads it.
pub struct LogFormat<Own: OwnFailures, Job> {
    pub names: LogNames,
    pub read: fn(&SuppliedLog<'_>) -> LogRecords<Vec<Own::Event>, Job>,
    /// `None` for a format that can only be read whole.
    pub follow: Option<Follow<Own>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogNames {
    /// The name in a saved analysis.
    pub format: &'static str,
    /// What a person types to choose it, and what the configuration of a collector calls it.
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

/// What the host read next of a log that it follows.
pub struct LogPage<'a> {
    pub bytes: &'a [u8],
    pub limits: NativeLogLimits,
    /// The file ends with `bytes`. Otherwise their last record may be cut off.
    pub last: bool,
    /// When the server started that writes the log, in RFC 3339.
    pub epoch: &'a str,
    /// Somebody answers for it that the server wrote the whole file after this start. Then a record from before means that
    /// it's another file. Otherwise the engine leaves out what it can't place or can't read, and says so.
    pub is_vouched_for: bool,
}

/// The complete records of a page. Of a file that somebody vouches for, they end before the first one that the engine
/// couldn't read.
pub struct PageRows<Own> {
    /// Each row under its own key.
    pub rows: Vec<(String, Own)>,
    /// The bytes of the page that these records take. The next page starts behind them.
    pub bytes: usize,
    pub left_out: UnreadFiles,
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
