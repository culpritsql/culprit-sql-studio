//! Diagnose recorded log volume with the admitted write targets and catalog evidence.

use std::collections::BTreeMap;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Scan, ScoreBasis, Tense, Verdict, Wording, Words,
    engine_policy::AnalysisPolicies,
    evidence::{RateBasis, Requirement, assesses_all_queries, complete_workload, query_stopped},
    query_health::ImageCompression,
    severity_score as base_score,
    statement_handle::{Handle, capitalize},
    workload_finding::{number, share_words, statement_evidence, workload_at_least, workload_ran_phrase},
};
use culprit_model::catalog::TableStat;
use culprit_model::finding::{
    Actionability, Category, Confidence, ElapsedTimeExplanation, FindingFacts, FindingLogWrite, FindingRole, Subject,
    SubjectKind,
};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{
    CheckId, Engine, EngineOwners, EngineRefusal, Fix, Result, ServerInfo, SettingChange, Severity, Unit, WriteLog,
    format, key, t,
};

const MB: f64 = 1024.0 * 1024.0;
const GB: f64 = 1024.0 * MB;
const LARGE_ROW_BYTES: f64 = 16.0 * 1024.0;
const LARGE_VALUE_SHARE: f64 = 0.5;

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LogTarget {
    pub table_position: usize,
    pub has_unused_index: bool,
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LogWriteInput {
    pub insert: bool,
    pub target: Option<LogTarget>,
}

pub struct LogVolumeDiagnosis<'a> {
    policies: &'a AnalysisPolicies,
    declaration: CheckDecl,
    writes: Contributed<BTreeMap<usize, LogWriteInput>>,
    handle: fn(&QueryStat) -> Handle,
}

impl<'a> LogVolumeDiagnosis<'a> {
    pub fn bind(
        id: CheckId,
        policies: &'a AnalysisPolicies,
        writes: Contributed<BTreeMap<usize, LogWriteInput>>,
        handle: fn(&QueryStat) -> Handle,
    ) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.applicability =
            Applicability::Where(|owner| owner.spec().check_support().large_rows_or_log_or_planning);
        declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
        declaration.refine_role = Some(FindingRole::LogVolume);
        declaration.requires = &[Requirement::Observed(|scan| {
            assesses_all_queries(scan, Some("query costs"), |query| {
                query
                    .costs
                    .as_ref()
                    .and_then(|costs| costs.log_bytes)
                    .is_some_and(|bytes| bytes.is_finite() && bytes >= 0.0)
            })
        })];
        Self { declaration, policies, writes, handle }
    }
}

impl Diagnosis for LogVolumeDiagnosis<'_> {
    type Case<'s> = LogWrites<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let writes = scan.contribution(&self.writes)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else {
            return if writes.is_empty() { Ok(Vec::new()) } else { Err(EngineRefusal::InvalidSource.into()) };
        };
        let observed = writes
            .iter()
            .map(|(position, input)| {
                if input.target.is_some_and(|target| target.table_position >= fields.tables.len()) {
                    return Err(EngineRefusal::InvalidSource.into());
                }
                Ok((workload.queries.get(*position).ok_or(EngineRefusal::InvalidSource)?, *input))
            })
            .collect::<Result<Vec<_>>>()?;
        let target = |input: &LogWriteInput| {
            let target = input.target?;
            Some((&fields.tables[target.table_position], target.has_unused_index))
        };
        let policy = self.policies.statements_for(scan.engine());
        let compression = (policy.image_compression)(&fields.settings);
        let complete = complete_workload(workload, &fields.sources);
        Ok(cases(workload, scan.server(), scan.engine(), observed.into_iter(), compression, target, |q| {
            query_stopped(workload, q, complete).is_some()
        })
        .into_iter()
        .map(decision)
        .collect())
    }

    fn verdict(&self, case: &LogWrites<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &LogWrites<'_>) -> Words {
        words((self.handle)(case.q), case, |name, value| wording.setting_change(name, value))
    }
}

culprit_check_kit::diagnose!(LogVolumeDiagnosis<'_>);

/// A write that makes a large share of the log, or many kilobytes of it per row, with a volume a day behind it.
pub struct LogWrites<'s> {
    engine: Engine,
    q: &'s QueryStat,
    workload: &'s Workload,
    score: f64,
    stopped: bool,
    bytes: f64,
    share: f64,
    per_row: Option<f64>,
    /// An estimated share for uncompressed images or the recorded count.
    images: Images,
    /// The table it changes, when it keeps an index nobody reads.
    unread_on: Option<&'s TableStat>,
    fix: LogFix<'s>,
    severity: Severity,
}

/// The full-page images recorded in a statement's write-ahead log.
#[derive(Clone, Copy)]
pub enum Images {
    /// Upper bound on the share of the log from uncompressed pages.
    Share(f64),
    /// The uncompressed pages would account for at least half the bytes.
    Count {
        count: f64,
        compressed: bool,
    },
    None,
}

/// The change that writes less log.
#[derive(Clone, Copy)]
pub enum LogFix<'s> {
    /// The table it changes has rows of mostly large values, logged in full: its average row, and their share.
    LargeValues {
        table: &'s TableStat,
        average: f64,
        share: f64,
    },
    /// PostgreSQL: touch each page once per checkpoint, and what to do about full-page images.
    Wal(ImagesFix),
    /// SQL Server: an insert logs the rows it adds.
    Insert,
    Rewrite,
}

#[derive(Clone, Copy)]
pub enum ImagesFix {
    /// The uncompressed images dominate and the owner identifies a supported setting.
    Compress { setting: &'static str },
    /// Images are already compressed.
    Compressed,
    /// It isn't known: both levers, conditionally.
    Unknown,
}

/// A table's average row and the share of its data in large-value pages, when its rows are mostly large values (the
/// bar large-rows holds them to, whatever the table's size): an insert or an update that sets them logs them in full.
fn large_values(t: &TableStat) -> Option<(f64, f64)> {
    let rows = table_rows(t)?;
    let (size, large) = split_bytes(t)?;
    let versions = rows + t.dead_rows.unwrap_or(0.0).max(0.0);
    (size / versions >= LARGE_ROW_BYTES && large / size >= LARGE_VALUE_SHARE).then(|| (size / rows, large / size))
}

/// The rows a table holds, as far as its size per row goes. PostgreSQL's live-row counter starts again from zero after
/// a statistics reset, a crash or a failover, while the planner's count (reltuples) doesn't: the larger of the two.
fn table_rows(t: &TableStat) -> Option<f64> {
    let planner = t.storage.as_ref().and_then(|s| s.planner_rows);
    match (t.rows, planner) {
        (Some(live), Some(planner)) => Some(live.max(planner)),
        (rows, planner) => rows.or(planner),
    }
    .filter(|r| *r >= 1.0)
}

/// A table's own data and the part of it in large-value pages: its in-row, large-value and row-overflow pages when the
/// engine splits them. `None` when it doesn't.
fn split_bytes(t: &TableStat) -> Option<(f64, f64)> {
    let large = t.lob_bytes? + t.overflow_bytes.unwrap_or(0.0);
    let total = match t.in_row_bytes {
        Some(in_row) => in_row + large,
        None => t.data_bytes?,
    };
    (total > 0.0).then_some((total, large))
}

fn cases<'s>(
    workload: &'s Workload,
    server: &ServerInfo,
    engine: Engine,
    queries: impl Iterator<Item = (&'s QueryStat, LogWriteInput)>,
    compression: Option<ImageCompression>,
    target: impl Fn(&LogWriteInput) -> Option<(&'s TableStat, bool)>,
    stopped: impl Fn(&QueryStat) -> bool,
) -> Vec<LogWrites<'s>> {
    let profile = engine.spec();
    let writes_wal = profile.statement_metrics().log == WriteLog::Wal;
    let compression = compression.filter(|_| writes_wal);
    let page_bytes = profile.page_size_kb().filter(|_| writes_wal).map(|size| f64::from(size) * 1024.0);
    let mut cases: Vec<_> = queries
        .filter_map(|(q, input)| {
            let costs = q.costs.as_ref()?;
            let bytes = costs.log_bytes?;
            let share = costs.log_share.unwrap_or(0.0);
            let rows = q.rows.unwrap_or(0.0);
            // Bytes per row whenever it changed rows: a few hundred rows of large values say as much as a million.
            let per_row = (rows > 0.0).then(|| bytes / rows);
            // A share of the log, or many kilobytes a row, is a threshold only with a volume a day behind it: 30% of a
            // quiet hour is nothing, and neither is 3 GB over three years.
            let heavy_share = share >= 0.3 && workload_at_least(workload, server, profile, q, bytes, GB);
            let heavy_rows = per_row.is_some_and(|b| b >= 4_096.0)
                && workload_at_least(workload, server, profile, q, bytes, 100.0 * MB);
            (heavy_share || heavy_rows).then_some((q, input, costs, bytes, share, per_row))
        })
        .map(|(q, input, costs, bytes, share, per_row)| {
            // Empty page space and compression can shrink each image. Give an
            // estimate only for uncompressed pages with a known size.
            let images = match (costs.log_full_pages, page_bytes) {
                (Some(count), Some(size)) if count > 0.0 && count * size >= 0.5 * bytes => match compression {
                    Some(ImageCompression::Disabled { .. }) => Images::Share((count * size / bytes).min(1.0)),
                    _ => Images::Count { count, compressed: compression == Some(ImageCompression::Enabled) },
                },
                _ => Images::None,
            };
            let busy = share >= 0.5 && workload_at_least(workload, server, profile, q, bytes, GB);
            // Wide rows of log are Medium with a volume behind them: 100 MB a day, not 100 MB over a month.
            let wide = per_row.is_some_and(|b| b >= 8_192.0)
                && workload_at_least(workload, server, profile, q, bytes, 100.0 * MB);
            let severity = if busy || wide { Severity::Medium } else { Severity::Low };
            // Ranked by the log it writes a day, not by the statement's share of database time: a quarter of a quiet
            // database's time spent writing a few megabytes of log a day is no log problem.
            let a_day = if profile.workload_window_start_is_exact_reset()
                && !culprit_model::version_at_least(&server.version, [14, 0, 0])
                && !workload.is_windowed()
            {
                0.0
            } else {
                workload.rate_per_day_of(q, bytes).unwrap_or(0.0)
            };
            let score = base_score(severity) + (a_day / MB).max(1.0).log10().min(4.0) * 3.0;
            // The table it changes: whether its rows are mostly large values (then the log is the data itself) and
            // whether it keeps an index nobody reads (then dropping it is advice, not a guess).
            let table = target(&input);
            let target = table.map(|(table, _)| table);
            let unread = table.is_some_and(|(_, unread)| unread);
            let large = target.and_then(|t| large_values(t).map(|(average, share)| (t, average, share)));
            let fix = if let Some((table, average, share)) = large {
                // Large values are logged in full: batching or dropping indexes can't shrink that (large-rows' fix can).
                LogFix::LargeValues { table, average, share }
            } else if writes_wal {
                LogFix::Wal(match (images, compression) {
                    (Images::Share(_), Some(ImageCompression::Disabled { setting })) => ImagesFix::Compress { setting },
                    (_, Some(ImageCompression::Enabled)) => ImagesFix::Compressed,
                    _ => ImagesFix::Unknown,
                })
            } else if input.insert {
                // An insert logs the rows it adds: nothing in them is "unchanged columns" to leave out.
                LogFix::Insert
            } else {
                LogFix::Rewrite
            };
            let case = LogWrites {
                engine,
                q,
                workload,
                score,
                stopped: stopped(q),
                bytes,
                share,
                per_row,
                images,
                unread_on: target.filter(|_| unread),
                fix,
                severity,
            };
            (case, score)
        })
        .collect();
    cases.sort_by(|a, b| b.1.total_cmp(&a.1));
    cases.truncate(5);
    cases.into_iter().map(|(case, _)| case).collect()
}

fn verdict(case: &LogWrites<'_>) -> Verdict {
    Verdict {
        severity: case.severity,
        confidence: Confidence::High,
        actionability: Actionability::OptionalImprovement,
        category: Category::Queries,
    }
}

fn decision(case: LogWrites<'_>) -> Decision<LogWrites<'_>> {
    let q = case.q;
    let mut evidence = statement_evidence(case.workload, q, case.severity);
    evidence.impact.score = ScoreBasis::Explicit(case.score);
    evidence.metrics = vec![
        number(key!("check.log_volume.metric.written"), case.bytes, Unit::Bytes),
        number(key!("check.log_volume.metric.share"), case.share, Unit::Ratio),
    ];
    if let Some(bytes) = case.per_row {
        evidence.metrics.push(number(key!("check.log_volume.metric.per_row"), bytes, Unit::Bytes));
    }
    let mut facts = FindingFacts {
        log_write: Some(FindingLogWrite { bytes: case.bytes, per_row: case.per_row }),
        ..Default::default()
    };
    facts.advice.running_totals_explained = !case.workload.is_windowed();
    Decision {
        subject_key: q.id.clone(),
        subject: Subject { kind: SubjectKind::Query, name: q.id.clone() },
        evidence,
        facts,
        rate_basis: RateBasis::ObservedTotal,
        tense: if case.stopped { Tense::Historical } else { Tense::Current },
        case,
    }
}

fn words(
    handle: Handle,
    w: &LogWrites<'_>,
    setting_change: impl Fn(&str, &culprit_model::SettingValue<'_>) -> SettingChange,
) -> Words {
    let LogWrites { engine, q, workload, bytes, share, per_row, .. } = *w;
    let writes_wal = engine.spec().statement_metrics().log == WriteLog::Wal;
    // The log by its engine's name, as the messages' `select` reads it: WAL, or the transaction log.
    let log = if writes_wal { "wal" } else { "transaction_log" };
    let mut words = Words::default();
    let handle = capitalize(&handle.words());
    // A statement that stopped running is told in the past.
    let tense = if w.stopped { "past" } else { "present" };
    words.title = match per_row {
        Some(b) if b >= 4_096.0 => {
            t!("check.log_volume.title.per_row", handle = &handle, tense = tense, bytes = format::bytes(b), log = log)
        }
        // The share is of what statements wrote: autovacuum's and checkpoints' WAL isn't in it.
        _ => t!(
            "check.log_volume.title.share",
            handle = &handle,
            tense = tense,
            share = format::percent(share),
            log = log
        ),
    };
    let (written, ran, of_all) = (format::bytes(bytes), workload_ran_phrase(Some(workload), q), format::percent(share));
    let mut summary = vec![match per_row {
        Some(b) => t!(
            "check.log_volume.summary.wrote_per_row",
            bytes = written,
            log = log,
            ran = ran,
            share = of_all,
            per_row = format::bytes(b)
        ),
        None => t!("check.log_volume.summary.wrote", bytes = written, log = log, ran = ran, share = of_all),
    }];
    match w.images {
        Images::Share(s) => summary.push(t!("check.log_volume.summary.images_share", share = format::percent(s))),
        Images::Count { count, compressed: false } => {
            summary.push(t!("check.log_volume.summary.images", count = format::count(count)))
        }
        Images::Count { count, compressed: true } => {
            summary.push(t!("check.log_volume.summary.images_compressed", count = format::count(count)))
        }
        Images::None => {}
    }
    words.summary = summary.join(" ");
    words.impact_label = t!("check.log_volume.impact", bytes = format::bytes(bytes), log = log);
    words.metric_labels = vec![t!("check.log_volume.metric.written"), t!("check.log_volume.metric.share")];
    if per_row.is_some() {
        words.metric_labels.push(t!("check.log_volume.metric.per_row"));
    }
    let drop_unread = w.unread_on.map(|t| t!("check.log_volume.fix.drop_unread", log = log, table = &t.name));
    let mut fix = Vec::new();
    let mut sql = None;
    match w.fix {
        LogFix::LargeValues { table, average, share } => {
            fix.push(t!(
                "check.log_volume.fix.large_values",
                table = &table.name,
                average = format::bytes(average),
                share = share_words(share),
                log = log
            ));
            fix.push(t!("check.large_rows.fix.compress", engine = engine.id().as_str()));
            fix.extend(drop_unread);
        }
        LogFix::Wal(images) => {
            fix.push(t!("check.log_volume.fix.batch_pages"));
            fix.extend(drop_unread);
            fix.push(match images {
                ImagesFix::Compress { setting } => {
                    let change = setting_change(setting, &engine.spec().setting_on());
                    sql = change.sql.map(culprit_model::SuggestedSql::advice);
                    t!("check.log_volume.fix.compress_images", how = &change.how)
                }
                ImagesFix::Compressed => t!("check.log_volume.fix.images_compressed"),
                ImagesFix::Unknown => t!("check.log_volume.fix.images_unknown"),
            });
        }
        LogFix::Insert => {
            fix.push(t!("check.log_volume.fix.insert", log = log));
            fix.extend(drop_unread);
        }
        LogFix::Rewrite => {
            fix.push(t!("check.log_volume.fix.rewrite"));
            fix.extend(drop_unread);
        }
    }
    words.fix = Some(Fix { summary: fix.join(" "), sql, cost: None });
    // On running totals the log it wrote holds every run from before the change: two scans show it, per row
    // (batching writes more of it per run, not per row).
    let now =
        t!("check.log_volume.verify.now", bytes = format::bytes(bytes), rows = format::count(q.rows.unwrap_or(0.0)));
    words.verify = vec![match (!workload.is_windowed()).then(|| workload.source_name()) {
        Some(source) => t!("check.log_volume.verify.between_scans", log = log, source = source, now = now),
        None => t!("check.log_volume.verify.rescan", log = log),
    }];
    words
}
