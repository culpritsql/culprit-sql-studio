//! Query logs an application's framework already writes, read into a workload. For an engine that keeps no statement
//! statistics (SQLite), the only record of which statements ran and how long they took is what the application logged;
//! Culprit asks for no change to get it, it reads the log a framework writes anyway:
//!
//! - Rails (`Product Load (12.4ms)  SELECT …`, its log at debug level),
//! - Django (`(0.012) SELECT …; args=…`, `django.db.backends` at DEBUG),
//! - Entity Framework Core (`Executed DbCommand (12ms) […]` and the SQL below it),
//! - Phoenix/Ecto (`QUERY OK … db=1.2ms` and the SQL below it),
//! - JSON lines (`{"sql": …, "ms": …, "at": …}`), for anything that already logs that way.
//!
//! Each format is a module implementing [`Format`]; [`formats`] lists them, and a new framework is one more. Entries are
//! fingerprinted as they arrive ([`Aggregator`]) with bounded retained state. A resource limit marks the input as
//! partial; the result is an ordinary [`Workload`] for the complete observed records, ranked by total time.

mod formats;

use std::collections::HashMap;

use culprit_model::UtcInstant;
use culprit_model::dialect::grammar::GrammarProfile;
use culprit_model::sql::fingerprint::{fingerprint_for_grammar, id};
use culprit_model::time::{Clock, parse_clock, seconds};
use culprit_model::workload::{LoggedFailure, QueryStat, RequestEvidence, StatementOrigin, Workload};

pub use formats::formats;

/// When an entry ran: seconds since 1970, and whether the log said which time zone (a local time without one still
/// measures how long the log spans, but is never shown as UTC).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Moment {
    pub epoch: f64,
    pub zoned: bool,
}

impl Moment {
    /// A time as a log writes it, with or without its zone.
    fn read(text: &str) -> Option<Self> {
        let clock = parse_clock(text.trim())?;
        Some(Self { epoch: seconds(clock.read_as_utc()), zoned: matches!(clock, Clock::Utc(_)) })
    }
}

/// One statement as the log recorded it.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Entry {
    pub sql: String,
    pub ms: f64,
    pub at: Option<Moment>,
    pub error_code: Option<&'static str>,
    /// Consumed transiently and hashed; the original identifier never reaches a snapshot.
    pub request_id: Option<String>,
}

/// A framework's log format: recognizes its lines and turns them into entries. A format whose entry spans several lines
/// keeps it between calls and hands it over when the next line shows it ended, or at [`Format::finish`].
pub trait Format {
    /// How a person names it: "Rails".
    fn name(&self) -> &'static str;
    /// Whether a line is unmistakably this format's, to tell which format a log is.
    fn recognizes(&self, line: &str) -> bool;
    /// Read one line; push the entries it completes.
    fn line(&mut self, line: &str, out: &mut Vec<Entry>);
    /// The end of the log: push an entry still being read.
    fn finish(&mut self, _out: &mut Vec<Entry>) {}
    /// A record exceeded the format's bounded pending buffer; the caller must report partial coverage.
    fn limited(&self) -> bool {
        false
    }
}

/// Lines read to tell the format.
const DETECT_LINES: usize = 5_000;
pub const MAX_STATEMENT_BYTES: usize = 64 * 1024;
const MAX_SHAPES: usize = 10_000;
const MAX_RETAINED_BYTES: usize = 32 * 1024 * 1024;
const MAX_REQUEST_IDS: usize = 64_000;

/// The format whose lines `sample` holds most of, if `sample` yields at least one SQL statement with a duration.
pub fn detect<'a>(sample: impl IntoIterator<Item = &'a str>) -> Option<Box<dyn Format>> {
    detect_format(sample, None)
}

fn detect_format<'a>(
    sample: impl IntoIterator<Item = &'a str>,
    decoder: Option<culprit_model::profile::QueryLogDecoder>,
) -> Option<Box<dyn Format>> {
    let mut bytes = 0usize;
    let lines: Vec<&str> = sample
        .into_iter()
        .take(DETECT_LINES)
        .take_while(|line| {
            bytes = bytes.saturating_add(line.len());
            bytes <= 4 * 1024 * 1024
        })
        .collect();
    let winner = formats::for_log(decoder)
        .into_iter()
        .enumerate()
        .filter_map(|(index, mut f)| {
            let hits = lines.iter().filter(|l| f.recognizes(l)).count();
            if hits == 0 {
                return None;
            }
            let mut out = Vec::new();
            for line in &lines {
                f.line(line, &mut out);
            }
            f.finish(&mut out);
            let has_timed_sql = out.iter().any(|e| formats::starts_like_sql(&e.sql) && e.ms.is_finite() && e.ms >= 0.0);
            has_timed_sql.then_some((hits, index))
        })
        .max_by_key(|(hits, _)| *hits)
        .map(|(_, index)| index)?;
    formats::for_log(decoder).into_iter().nth(winner)
}

/// Statements grouped by shape as they arrive.
pub struct Aggregator {
    grammar: &'static GrammarProfile,
    shapes: HashMap<String, Shape>,
    retained_bytes: usize,
    request_ids: usize,
    limited: bool,
    first: Option<Moment>,
    last: Option<Moment>,
    entries: u64,
    total_ms: f64,
    failures: HashMap<(String, String), LoggedFailure>,
}

struct Shape {
    display: String,
    runs: f64,
    total_ms: f64,
    stddev_ms: f64,
    max_ms: f64,
    first: Option<Moment>,
    last: Option<Moment>,
    requests: HashMap<String, u32>,
    requests_truncated: bool,
}

impl Aggregator {
    pub fn with_grammar(grammar: &'static GrammarProfile) -> Self {
        Aggregator {
            grammar,
            shapes: HashMap::new(),
            retained_bytes: 0,
            request_ids: 0,
            limited: false,
            first: None,
            last: None,
            entries: 0,
            total_ms: 0.0,
            failures: HashMap::new(),
        }
    }

    pub fn add(&mut self, entry: &Entry) {
        if self.limited {
            return;
        }
        if entry.sql.len() > MAX_STATEMENT_BYTES {
            self.limited = true;
            return;
        }
        let print = fingerprint_for_grammar(&entry.sql, self.grammar);
        if print.key.is_empty() {
            return;
        }
        if entry.ms.is_finite() && entry.ms >= 0.0 && !(self.total_ms + entry.ms).is_finite() {
            self.limited = true;
            return;
        }
        let new_shape = entry.ms.is_finite() && entry.ms >= 0.0 && !self.shapes.contains_key(&print.key);
        let new_failure =
            entry.error_code.is_some_and(|code| !self.failures.contains_key(&(print.key.clone(), code.into())));
        let shape_bytes =
            if new_shape { print.key.len() + print.display.len() + std::mem::size_of::<Shape>() } else { 0 };
        let failure_bytes = if new_failure { print.key.len() + print.display.len() + 256 } else { 0 };
        if (new_shape && self.shapes.len() >= MAX_SHAPES)
            || (new_failure && self.failures.len() >= MAX_SHAPES)
            || self.retained_bytes.saturating_add(shape_bytes).saturating_add(failure_bytes) > MAX_RETAINED_BYTES
        {
            self.limited = true;
            return;
        }
        self.retained_bytes += shape_bytes + failure_bytes;
        if !print.key.is_empty()
            && let Some(code) = entry.error_code
        {
            let at = entry.at.filter(|a| a.zoned);
            let at = at.and_then(|a| UtcInstant::parse(&culprit_model::format::iso_from_epoch(a.epoch)).ok());
            let failure = self.failures.entry((print.key.clone(), code.into())).or_insert_with(|| LoggedFailure {
                query_id: id(&print.key),
                statement: print.display.clone(),
                code: code.into(),
                count: 0.0,
                first_at: at.clone(),
                last_at: at.clone(),
            });
            failure.count += 1.0;
            if let Some(at) = at {
                failure.first_at = failure.first_at.take().into_iter().chain([at.clone()]).min();
                failure.last_at = failure.last_at.take().max(Some(at));
            }
        }
        if print.key.is_empty() || !entry.ms.is_finite() || entry.ms < 0.0 {
            return;
        }
        self.entries += 1;
        self.total_ms += entry.ms;
        let earliest = |a: Option<Moment>, b: Option<Moment>| match (a, b) {
            (Some(a), Some(b)) => Some(if b.epoch < a.epoch { b } else { a }),
            (a, b) => a.or(b),
        };
        let latest = |a: Option<Moment>, b: Option<Moment>| match (a, b) {
            (Some(a), Some(b)) => Some(if b.epoch > a.epoch { b } else { a }),
            (a, b) => a.or(b),
        };
        self.first = earliest(self.first, entry.at);
        self.last = latest(self.last, entry.at);
        let shape = self.shapes.entry(print.key).or_insert_with(|| Shape {
            display: print.display,
            runs: 0.0,
            total_ms: 0.0,
            stddev_ms: 0.0,
            max_ms: 0.0,
            first: None,
            last: None,
            requests: HashMap::new(),
            requests_truncated: false,
        });
        let old_mean = shape.total_ms / shape.runs.max(1.0);
        shape.runs += 1.0;
        // Update population standard deviation directly. Squaring large finite durations can overflow even when
        // their mean, total and standard deviation are all representable; hypot avoids that intermediate square.
        let delta = (entry.ms - old_mean) / shape.runs;
        shape.stddev_ms =
            (shape.stddev_ms * ((shape.runs - 1.0) / shape.runs).sqrt()).hypot(delta * (shape.runs - 1.0).sqrt());
        shape.total_ms += entry.ms;
        shape.max_ms = shape.max_ms.max(entry.ms);
        shape.first = earliest(shape.first, entry.at);
        shape.last = latest(shape.last, entry.at);
        if let Some(request) = &entry.request_id {
            let hashed = id(request);
            let existing = shape.requests.contains_key(&hashed);
            if existing || (shape.requests.len() < 10_000 && self.request_ids < MAX_REQUEST_IDS) {
                if !existing {
                    self.request_ids += 1;
                }
                let count = shape.requests.entry(hashed).or_default();
                *count = count.saturating_add(1);
            } else {
                shape.requests_truncated = true;
            }
        }
    }

    /// Whether a resource budget ended aggregation. The retained entries describe only the observed prefix.
    pub fn limited(&self) -> bool {
        self.limited
    }

    /// Statements read so far.
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// Keep only the shapes `keep` accepts (by their text): a log can hold another database's statements (one Rails log
    /// for an app's primary, cache and queue databases). Returns how many statements were left out; the totals and the
    /// workload are of the rest.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) -> u64 {
        self.failures.retain(|_, failure| keep(&failure.statement));
        let before = self.entries;
        self.shapes.retain(|_, shape| {
            let kept = keep(&shape.display);
            if !kept {
                self.entries -= shape.runs as u64;
            }
            kept
        });
        // Regrouping already bounded nonnegative totals can round differently at f64::MAX.
        self.total_ms = self.shapes.values().map(|s| s.total_ms).sum::<f64>().min(f64::MAX);
        self.first = None;
        self.last = None;
        for shape in self.shapes.values() {
            if let Some(f) = shape.first {
                self.first = Some(match self.first {
                    Some(cur) if cur.epoch <= f.epoch => cur,
                    _ => f,
                });
            }
            if let Some(l) = shape.last {
                self.last = Some(match self.last {
                    Some(cur) if cur.epoch >= l.epoch => cur,
                    _ => l,
                });
            }
        }
        before - self.entries
    }

    pub fn failures(&self) -> Vec<LoggedFailure> {
        let mut failures: Vec<_> = self.failures.values().cloned().collect();
        failures.sort_by(|a, b| (&a.query_id, &a.code).cmp(&(&b.query_id, &b.code)));
        failures
    }

    /// The workload of a log in `format` ("Rails"): every shape's runs and time, the `top` heaviest kept as statements
    /// (the rest count in the totals). Its period is what the log's timestamps span, dated only when they say their
    /// zone; without timestamps it is unknown, so shares hold and rates aren't claimed.
    ///
    /// The caller chooses its native evidence types. A log contributes no plans, costs,
    /// variants or waits. A provider can attach that evidence after admission.
    pub fn workload<P, C, V, W>(self, format: &str, top: usize) -> Workload<P, C, V, W> {
        let iso = |m: Option<Moment>| m.filter(|m| m.zoned).map(|m| culprit_model::format::iso_from_epoch(m.epoch));
        let span_hours = match (self.first, self.last) {
            (Some(a), Some(b)) if b.epoch > a.epoch => Some((b.epoch - a.epoch) / 3600.0),
            _ => None,
        };
        let dated = span_hours.is_some();
        let total_time_ms = self.total_ms;
        let total_executions: f64 = self.shapes.values().map(|s| s.runs).sum();
        let query_count = self.shapes.len() as f64;
        let mut shapes: Vec<(String, Shape)> = self.shapes.into_iter().collect();
        // Only the first `top` shapes reach analysis. Break ties with the normalized SQL, independent of input order.
        shapes.sort_unstable_by(|a, b| b.1.total_ms.total_cmp(&a.1.total_ms).then_with(|| a.0.cmp(&b.0)));
        // Transaction control and pragmas are the framework's bookkeeping, not statements to tune: they count in the
        // totals (a slow COMMIT is time the database spent), but aren't ranked as queries.
        let queries = shapes
            .into_iter()
            .filter(|(key, _)| !bookkeeping(key))
            .take(top)
            .map(|(key, s)| {
                let mean = s.total_ms / s.runs.max(1.0);
                QueryStat {
                    recompile_on_execution: None,
                    text_is_cut: false,
                    native_identity: None,
                    native_plan_identity: None,
                    statement: None,
                    requests: (!s.requests.is_empty()).then(|| RequestEvidence {
                        requests: s.requests.len() as u32,
                        repeated_requests: s
                            .requests
                            .values()
                            .filter(|calls| RequestEvidence::is_repeated(**calls))
                            .count() as u32,
                        most_calls: s.requests.values().copied().max().unwrap_or(0),
                        sample_truncated: s.requests_truncated,
                    }),
                    plan_history: None,
                    variant_family: None,
                    resolved_write_target: None,
                    id: id(&key),
                    query_hash: None,
                    text: s.display,
                    parameters: None,
                    object_name: None,
                    executions: s.runs,
                    total_time_ms: s.total_ms,
                    mean_time_ms: mean,
                    max_time_ms: Some(s.max_ms),
                    stddev_time_ms: (s.runs > 1.0).then_some(s.stddev_ms),
                    cpu_time_ms: None,
                    rows: None,
                    logical_reads: None,
                    physical_reads: None,
                    temporary_work: None,
                    first_seen: iso(s.first),
                    last_seen: iso(s.last),
                    plans: Vec::new(),
                    plan: None,
                    waits: Vec::new(),
                    waits_coverage: None,
                    trend: None,
                    spread: None,
                    costs: None,
                    rows_affected: None,
                    plan_id: None,
                }
            })
            .collect();
        Workload {
            population: None,
            population_catalog: None,
            source_label: None,
            counter_set: None,
            eviction_rounds: None,
            history_inputs: Vec::new(),
            source: format!("{format} log"),
            kind: Some(culprit_model::WorkloadKind::QueryLog),
            // A record of its own period: never running totals to subtract from a previous scan's.
            windowed: true,
            log: Some(format.to_string()),
            window_start: if dated { iso(self.first) } else { None },
            window_end: if dated { iso(self.last) } else { None },
            window_hours: span_hours,
            total_time_ms,
            total_cpu_ms: None,
            recorded_totals: None,
            contributors: None,
            total_executions,
            query_count,
            queries,
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
        }
    }
}

/// `BEGIN`, `COMMIT`, `SAVEPOINT x`, `PRAGMA foreign_keys = ?`: statements a framework sends around the real ones.
fn bookkeeping(key: &str) -> bool {
    culprit_model::sql::is_session_statement(key)
}

/// A log being read: its format, told from its first lines, and the shapes so far. Lines are fed one at a time, so a
/// log is read without keeping it; [`Reader::limited`] reports when aggregation must stop.
pub struct Reader {
    format: Box<dyn Format>,
    aggregator: Aggregator,
    out: Vec<Entry>,
}

impl Reader {
    pub fn detect_for<'a>(sample: impl IntoIterator<Item = &'a str>, engine: culprit_model::Engine) -> Option<Self> {
        let format = detect_format(sample, engine.spec().capabilities.query_log_status)?;
        Some(Self { format, aggregator: Aggregator::with_grammar(engine.grammar()), out: Vec::new() })
    }

    /// The format's name: "Rails".
    pub fn format(&self) -> &'static str {
        self.format.name()
    }

    pub fn line(&mut self, line: &str) {
        if self.limited() {
            return;
        }
        self.format.line(line, &mut self.out);
        self.aggregate_entries();
        self.aggregator.limited |= self.format.limited();
    }

    pub fn limited(&self) -> bool {
        self.aggregator.limited()
    }

    /// Discard a pending multiline record when an input budget cuts it short.
    pub fn discard_pending(self) -> Aggregator {
        self.aggregator
    }

    /// The end of the log: the shapes read.
    pub fn finish(mut self) -> Aggregator {
        self.format.finish(&mut self.out);
        self.aggregate_entries();
        self.aggregator
    }

    fn aggregate_entries(&mut self) {
        let grammar = self.aggregator.grammar;
        for entry in self.out.drain(..) {
            // The reader uses the shared classifier unchanged, so a marker comment at any position is Culprit's.
            if !StatementOrigin::from_sql_for_grammar(&entry.sql, grammar).0.is_culprit() {
                self.aggregator.add(&entry);
            }
        }
    }
}

#[cfg(test)]
mod budget_tests {

    use super::*;
    use culprit_portable_roster::engine_ids;

    fn sqlite() -> culprit_model::Engine {
        culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap().require(&engine_ids::SQLITE).unwrap()
    }

    #[test]
    fn normalized_shape_breaks_ties_before_the_workload_cutoff() {
        let grammar = sqlite().grammar();
        for order in [["c", "a", "b"], ["b", "c", "a"], ["a", "b", "c"]] {
            let mut reader = Aggregator::with_grammar(grammar);
            for table in order {
                reader.add(&Entry { sql: format!("SELECT * FROM {table}"), ms: 1.0, ..Default::default() });
            }
            let workload: Workload = reader.workload("test", 2);
            assert_eq!(workload.total_time_ms, 3.0);
            let tables = workload.queries.iter().map(|query| query.text.to_lowercase()).collect::<Vec<_>>();
            assert_eq!(tables, ["select * from a", "select * from b"]);
        }
    }

    #[test]
    fn repetition_counts_keep_the_saved_contract_at_nine_ten_and_eleven_calls() {
        let mut reader = Aggregator::with_grammar(sqlite().grammar());
        for calls in [9, 10, 11] {
            for _ in 0..calls {
                reader.add(&Entry {
                    sql: "SELECT * FROM orders".into(),
                    ms: 1.0,
                    request_id: Some(calls.to_string()),
                    ..Default::default()
                });
            }
        }
        let workload: Workload = reader.workload("test", 1);
        let counts = workload.queries[0].requests.as_ref().unwrap();
        let saved: RequestEvidence =
            serde_json::from_str(r#"{"requests":3,"repeated_requests":2,"most_calls":11,"sample_truncated":false}"#)
                .unwrap();
        assert_eq!(counts, &saved);
    }

    #[test]
    fn finite_durations_cannot_overflow_report_totals() {
        for distinct_shapes in [false, true] {
            let mut a = Aggregator::with_grammar(sqlite().grammar());
            for i in 0..3 {
                a.add(&Entry {
                    sql: format!("SELECT * FROM t_{}", if distinct_shapes { i } else { 0 }),
                    ms: f64::MAX / 2.0,
                    ..Default::default()
                });
            }
            assert!(a.limited());
            assert_eq!(a.entries(), 2);
            // Filtering a shared log must also leave finite totals.
            a.retain(|_| true);
            let workload: Workload = a.workload("test", 10);
            assert!(workload.total_time_ms.is_finite());
            assert_eq!(workload.total_executions, 2.0);
            let json = serde_json::to_vec(&workload).unwrap();
            let _: Workload = serde_json::from_slice(&json).unwrap();
        }
    }

    #[test]
    fn standard_deviation_does_not_square_large_durations() {
        let mut a = Aggregator::with_grammar(sqlite().grammar());
        for ms in [1e200, 3e200] {
            a.add(&Entry { sql: "SELECT * FROM items".into(), ms, ..Default::default() });
        }
        assert!(!a.limited());
        let w: Workload = a.workload("test", 10);
        let stddev = w.queries[0].stddev_time_ms.unwrap();
        assert!((stddev / 1e200 - 1.0).abs() < 1e-12);
        let json = serde_json::to_vec(&w).unwrap();
        let _: Workload = serde_json::from_slice(&json).unwrap();
    }

    #[test]
    fn distinct_shapes_and_long_statements_are_bounded() {
        let mut a = Aggregator::with_grammar(sqlite().grammar());
        for i in 0..=MAX_SHAPES {
            a.add(&Entry { sql: format!("SELECT * FROM t_{i}"), ms: 1.0, ..Default::default() });
        }
        assert!(a.limited());
        let w: Workload = a.workload("test", usize::MAX);
        assert_eq!(w.query_count, MAX_SHAPES as f64);
        assert_eq!(w.total_executions, MAX_SHAPES as f64);
        let mut a = Aggregator::with_grammar(sqlite().grammar());
        a.add(&Entry { sql: "x".repeat(MAX_STATEMENT_BYTES + 1), ms: 1.0, ..Default::default() });
        assert!(a.limited() && a.entries() == 0);
    }

    #[test]
    fn oversized_multiline_statements_are_discarded_whole() {
        let sample = [
            "Executed DbCommand (1ms) [Parameters=[], CommandType='Text', CommandTimeout='30']",
            "  SELECT value FROM items",
        ];
        let mut reader = Reader::detect_for(sample, sqlite()).unwrap();
        for line in sample {
            reader.line(line);
        }
        for _ in 0..1024 {
            reader.line(&format!("  {}", "x".repeat(128)));
        }
        assert!(reader.limited());
        assert_eq!(reader.discard_pending().entries(), 0);
    }

    #[test]
    fn request_samples_have_a_global_bound_and_report_truncation() {
        let mut a = Aggregator::with_grammar(sqlite().grammar());
        for shape in 0..7 {
            for request in 0..10_000 {
                a.add(&Entry {
                    sql: format!("SELECT * FROM t_{shape}"),
                    ms: 1.0,
                    request_id: Some(request.to_string()),
                    ..Default::default()
                });
            }
        }
        assert_eq!(a.request_ids, MAX_REQUEST_IDS);
        assert!(!a.limited(), "timing totals still cover all calls");
        let w: Workload = a.workload("test", 10);
        assert_eq!(w.total_executions, 70_000.0);
        assert!(w.queries.iter().any(|q| q.requests.as_ref().unwrap().sample_truncated));
    }
}
