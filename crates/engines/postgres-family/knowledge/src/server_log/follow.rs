//! Reads a log page by page while the server writes it.
use super::{LogFailure, NativeLogLimits, NativeLogProblem, OwnDeadlock, ParsedLogPage, StructuredFormat};
use super::{parse_prefix, parse_sealed_page};
use culprit_model::{Result, UtcInstant, coverage::UnreadFiles, error_detail::CollectionStop};
use culprit_protocol::own_logs::{LogPage, PageRows};

struct Page<Own> {
    failures: Vec<LogFailure<Own>>,
    bytes: usize,
    left_out: UnreadFiles,
}

/// The failures of a page, each under the key of its place in the page.
pub fn follow<Own: OwnDeadlock, Fact>(
    page: &LogPage<'_>,
    format: StructuredFormat,
    fact: impl Fn(Box<LogFailure<Own>>) -> Fact,
) -> Result<PageRows<Fact>> {
    let started = second(page.epoch)?;
    let Page { failures, bytes, left_out } =
        if page.is_vouched_for { read_vouched_for(page, format, started) } else { read_found(page, format, started) }?;
    let keyed = |row: LogFailure<Own>| Ok((row.key()?, fact(Box::new(row))));
    Ok(PageRows { rows: failures.into_iter().map(keyed).collect::<Result<_>>()?, bytes, left_out })
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

fn parse(input: &[u8], format: StructuredFormat, limits: NativeLogLimits, last: bool) -> Result<ParsedLogPage> {
    if last {
        match parse_sealed_page(input, format, limits) {
            Err(NativeLogProblem::InvalidUtf8) => parse_prefix(input, format, limits),
            page => page,
        }
    } else {
        parse_prefix(input, format, limits)
    }
    .map_err(|_| invalid())
}

/// The server's log can leave out the fractions of a second, so only an earlier whole second is from before the start.
fn second(time: &str) -> Result<i64> {
    Ok(UtcInstant::parse(time).map_err(|_| invalid())?.millis().div_euclid(1000))
}

/// `None` if nobody knows it, because the time has no zone.
fn is_earlier<Own>(row: &LogFailure<Own>, started: i64) -> Result<Option<bool>> {
    Ok(row.timestamp_utc.as_deref().map(second).transpose()?.map(|at| at < started))
}

/// Up to the first record that can't be read. A record from before the server's start means that the file is another one.
fn read_vouched_for<Own: OwnDeadlock>(page: &LogPage<'_>, format: StructuredFormat, started: i64) -> Result<Page<Own>> {
    let LogPage { bytes, limits, last, .. } = *page;
    let page = parse(bytes, format, limits, last)?;
    let mut first_issue = page.batch.issues.first().map(|issue| issue.position);
    let mut failures = Vec::new();
    for row in page.batch.records {
        if first_issue.is_some_and(|position| row.position >= position) {
            break;
        }
        let position = row.position;
        let Ok(row) = row.into_failure::<Own>() else {
            first_issue = Some(position);
            break;
        };
        if is_earlier(&row, started)? == Some(true) {
            return Err(CollectionStop::SourceChanged.error());
        }
        failures.push(row);
    }
    let bytes = match first_issue {
        Some(0) => return Err(invalid()),
        Some(position) => {
            let limits = NativeLogLimits { records: position as usize, ..limits };
            parse(bytes, format, limits, last)?.consumed_bytes
        }
        None if page.consumed_bytes == 0 && page.batch.stopped.is_some() => return Err(invalid()),
        None => page.consumed_bytes,
    };
    Ok(Page { failures, bytes, left_out: UnreadFiles::default() })
}

/// Everything that can be read and is from this run of the server. The limit of records is for the failures here, since a
/// server can write any number of other records.
fn read_found<Own: OwnDeadlock>(page: &LogPage<'_>, format: StructuredFormat, started: i64) -> Result<Page<Own>> {
    let LogPage { bytes, limits, last, .. } = *page;
    let mut read = Page { failures: Vec::new(), bytes: 0, left_out: UnreadFiles::default() };
    while read.failures.len() < limits.records {
        let rest = &bytes[read.bytes..];
        let limits = NativeLogLimits { records: limits.records - read.failures.len(), ..limits };
        let ParsedLogPage { batch, consumed_bytes } = parse(rest, format, limits, last)?;
        read.bytes += consumed_bytes;
        read.left_out.unreadable += batch.issues.len() as u64;
        for record in batch.records {
            let Ok(mut row) = record.into_failure::<Own>() else {
                read.left_out.unreadable += 1;
                continue;
            };
            match is_earlier(&row, started)? {
                Some(false) => {
                    row.position = read.failures.len() as u32;
                    read.failures.push(row);
                }
                Some(true) => read.left_out.earlier_run += 1,
                None => read.left_out.without_zone += 1,
            }
        }
        match batch.stopped {
            Some(NativeLogProblem::RecordLimit) => {}
            // This record isn't text. What follows it is still good.
            Some(_) => {
                let rest = &bytes[read.bytes..];
                let Some(end) = format.end_of_record(rest, &mut false).or_else(|| last.then_some(rest.len())) else {
                    break;
                };
                read.bytes += end;
                read.left_out.unreadable += 1;
            }
            None => break,
        }
    }
    if last && read.failures.len() < limits.records && read.bytes < bytes.len() {
        read.bytes = bytes.len();
        read.left_out.unreadable += 1;
    }
    Ok(read)
}
