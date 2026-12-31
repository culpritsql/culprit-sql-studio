//! Decodes the JSON and CSV logs of a server of the family. This module opens no files or connections and never enables
//! logging. Feed authentication, namespace qualification and history coverage belong to the caller; parsing a payload
//! cannot establish them.
//!
//! Native fields and SQLSTATE meanings:
//! https://www.postgresql.org/docs/current/runtime-config-logging.html
//! https://www.postgresql.org/docs/current/errcodes-appendix.html

mod csv;
mod failure;
mod json;
mod kind;
mod record;
#[cfg(test)]
mod tests;
pub mod words;

pub use culprit_model::plan::{NativeLogIssue, NativeLogLimits, NativeLogProblem};
pub use failure::{LogFailure, OwnDeadlock, native_identifier, native_text, process_id};
pub use kind::FailureKind;
pub use record::LogRecord;

use culprit_model::error::Result;
use culprit_protocol::own_logs::{LogPage, LogRecords, PageRows, SuppliedLog};

/// CSV log columns are positional. Require the declared layout instead of inferring a layout from row contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructuredFormat {
    /// PostgreSQL 15 and later `jsonlog`: one native JSON object per record.
    Json,
    /// PostgreSQL 13's documented 24-column `csvlog`, without leader PID and query ID.
    Csv13,
    /// PostgreSQL 14 and later's documented 26-column `csvlog`, including leader PID and query ID.
    Csv,
}
impl StructuredFormat {
    /// The columns of the CSV layout, by the names that the JSON log has for them.
    pub fn columns(self) -> &'static [&'static str] {
        if self == Self::Csv13 { &record::CSV_FIELDS[..24] } else { &record::CSV_FIELDS }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedLogBatch {
    /// Native failures retain input order and duplicate rows. Source qualification is required before any dedup.
    pub records: Vec<LogRecord>,
    pub issues: Vec<NativeLogIssue>,
    pub records_examined: u32,
    pub non_failure_records: u32,
    /// A framing or budget stop means the supplied payload was not fully examined.
    pub stopped: Option<NativeLogProblem>,
}
impl ParsedLogBatch {
    fn new() -> Self {
        Self { records: vec![], issues: vec![], records_examined: 0, non_failure_records: 0, stopped: None }
    }
    /// Only the supplied payload's parsing. It makes no claim about lost log records or historical coverage.
    pub fn input_complete(&self) -> bool {
        self.stopped.is_none() && self.issues.is_empty()
    }
    /// A native database name is affected context, not proof of feed/resource ownership or a current session join.
    pub fn database_context<'a>(&'a self, database: &'a str) -> impl Iterator<Item = &'a LogRecord> {
        self.records.iter().filter(move |record| record.database.as_deref() == Some(database))
    }
    fn accept(&mut self, decoded: std::result::Result<Option<LogRecord>, NativeLogProblem>) {
        let position = self.records_examined;
        self.records_examined += 1;
        match decoded {
            Ok(Some(mut record)) => {
                record.position = position;
                self.records.push(record);
            }
            Ok(None) => self.non_failure_records += 1,
            Err(problem) => self.issues.push(NativeLogIssue { position, problem }),
        }
    }
}

/// Parse a bounded supplied payload through the same decoder regardless of its independently approved acquisition.
/// Invalid native fields remain issues; valid earlier failures survive a later malformed or bounded record.
pub fn parse(
    input: &[u8],
    format: StructuredFormat,
    limits: NativeLogLimits,
) -> std::result::Result<ParsedLogBatch, NativeLogProblem> {
    Ok(parse_sealed_page(input, format, limits)?.batch)
}

/// A page cursor advances only past complete native records. Persist the offset with the sealed output.
pub struct ParsedLogPage {
    /// Outcomes for framed records. An unframed tail can remain even when this batch has no issues.
    pub batch: ParsedLogBatch,
    /// Byte offset in the supplied slice where the next read must begin.
    pub consumed_bytes: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InputEnd {
    Sealed,
    Open,
}

/// Decode a closed segment, including a final record terminated by EOF.
pub fn parse_sealed_page(
    input: &[u8],
    format: StructuredFormat,
    limits: NativeLogLimits,
) -> std::result::Result<ParsedLogPage, NativeLogProblem> {
    parse_page(input, format, limits, InputEnd::Sealed)
}

/// Decode complete records in a growing file or bounded read. A partial record belongs to the next read.
pub fn parse_prefix(
    input: &[u8],
    format: StructuredFormat,
    limits: NativeLogLimits,
) -> std::result::Result<ParsedLogPage, NativeLogProblem> {
    parse_page(input, format, limits, InputEnd::Open)
}

fn parse_page(
    input: &[u8],
    format: StructuredFormat,
    limits: NativeLogLimits,
    end: InputEnd,
) -> std::result::Result<ParsedLogPage, NativeLogProblem> {
    if !limits.is_valid() {
        return Err(NativeLogProblem::InvalidLimits);
    }
    if input.len() > limits.input_bytes {
        return Err(NativeLogProblem::InputLimit);
    }
    let (text, invalid_encoding) = match std::str::from_utf8(input) {
        Ok(value) => (value, false),
        Err(error) if end == InputEnd::Open => (
            std::str::from_utf8(&input[..error.valid_up_to()]).map_err(|_| NativeLogProblem::InvalidUtf8)?,
            error.error_len().is_some(),
        ),
        Err(_) => return Err(NativeLogProblem::InvalidUtf8),
    };
    let mut page = match format {
        StructuredFormat::Json => json::parse(text, limits, end),
        StructuredFormat::Csv13 | StructuredFormat::Csv => csv::parse(text, format, limits, end),
    };
    if invalid_encoding && page.batch.stopped.is_none() {
        page.batch.stopped = Some(NativeLogProblem::InvalidUtf8);
    }
    Ok(page)
}

/// Read a supplied structured log. Only a whole file may end without a line break after its last record.
pub fn decode_supplied<Own: OwnDeadlock, Job>(
    log: &SuppliedLog<'_>,
    format: StructuredFormat,
) -> LogRecords<Vec<LogFailure<Own>>, Job> {
    let parsed = if log.complete {
        parse(log.bytes, format, log.limits)
    } else {
        parse_prefix(log.bytes, format, log.limits).map(|page| page.batch)
    };
    match parsed {
        Ok(batch) => {
            let mut issues = batch.issues;
            let mut rows = Vec::new();
            for row in batch.records {
                let position = row.position;
                match row.into_failure() {
                    Ok(row) => rows.push(row),
                    Err(_) => issues.push(NativeLogIssue { position, problem: NativeLogProblem::NativeShape }),
                }
            }
            issues.sort_by_key(|issue| issue.position);
            LogRecords {
                rows,
                issues,
                stopped: batch.stopped,
                records_examined: batch.records_examined,
                non_failure_records: batch.non_failure_records,
                events: None,
            }
        }
        Err(problem) => LogRecords::unread(problem),
    }
}

/// The failures of a page and the bytes that its records take, up to the first record that can't be read. A record from
/// before the server's start means that the file is another one.
fn decode_page<Own: OwnDeadlock>(
    page: &LogPage<'_>,
    format: StructuredFormat,
) -> Result<(Vec<LogFailure<Own>>, usize)> {
    use culprit_model::error_detail::CollectionStop;

    let LogPage { bytes, limits, last, epoch } = *page;
    let invalid = || CollectionStop::InvalidPage.error();
    let started = culprit_model::parse_utc_instant(epoch).map_err(|_| invalid())?;
    let parse_with = |limits| {
        if last {
            match parse_sealed_page(bytes, format, limits) {
                Err(NativeLogProblem::InvalidUtf8) => parse_prefix(bytes, format, limits),
                page => page,
            }
        } else {
            parse_prefix(bytes, format, limits)
        }
        .map_err(|_| invalid())
    };
    let page = parse_with(limits)?;
    let mut first_issue = page.batch.issues.first().map(|issue| issue.position);
    let mut observations = Vec::new();
    for row in page.batch.records {
        if first_issue.is_some_and(|position| row.position >= position) {
            break;
        }
        let position = row.position;
        let Ok(row) = row.into_failure::<Own>() else {
            first_issue = Some(position);
            break;
        };
        // Native log clocks may truncate fractional seconds. Only an earlier whole second contradicts
        // the rotation producer's generation witness.
        if let Some(at) = &row.timestamp_utc
            && culprit_model::parse_utc_instant(at).map_err(|_| invalid())?.timestamp() < started.timestamp()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        observations.push(row);
    }
    let consumed = match first_issue {
        Some(0) => return Err(invalid()),
        Some(position) => parse_with(NativeLogLimits { records: position as usize, ..limits })?.consumed_bytes,
        None if page.consumed_bytes == 0 && page.batch.stopped.is_some() => return Err(invalid()),
        None => page.consumed_bytes,
    };
    Ok((observations, consumed))
}

/// The failures of a page, each under the key of its place in the page.
pub fn follow<Own: OwnDeadlock, Fact>(
    page: &LogPage<'_>,
    format: StructuredFormat,
    fact: impl Fn(Box<LogFailure<Own>>) -> Fact,
) -> Result<PageRows<Fact>> {
    let (rows, bytes) = decode_page(page, format)?;
    let keyed = |row: LogFailure<Own>| Ok((row.key()?, fact(Box::new(row))));
    Ok(PageRows { rows: rows.into_iter().map(keyed).collect::<Result<_>>()?, bytes })
}
