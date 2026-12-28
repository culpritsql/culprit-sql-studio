//! Diagnose recorded log volume with the admitted write targets and catalog evidence.

use std::sync::LazyLock;

use crate::indexes::AdmittedCatalog;
use crate::large_rows::{large_values, page_bytes};
use crate::refine::admitted_query_plan;
use crate::table_catalog::TableCatalogIndex;
use std::cell::OnceCell;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, SharedCheck, Tense, Verdict, Wording, Words,
    WorstCases,
    engine_policy::AnalysisPolicies,
    evidence::{
        RateBasis, complete_workload, query_stopped,
        requirements::{QueryMeasure, Requirement},
    },
    query_health::ImageCompression,
    severity_score as base_score,
    statement_handle::{Handle, first_verb, is_write_statement},
    workload_finding::{
        number, share_words, statement_evidence, workload_at_least, workload_is_dated, workload_ran_phrase,
    },
};
use culprit_model::catalog::TableStat;
use culprit_model::finding::{
    Actionability, Category, Confidence, ElapsedTimeExplanation, FindingFacts, FindingLogWrite, FindingRole, Subject,
    SubjectKind,
};
use culprit_model::i18n::CatalogKey;
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{
    CheckPlans, Engine, Fix, Result, ServerInfo, SettingChange, Severity, Unit, WriteLog, format, key, t,
};

const MB: f64 = 1024.0 * 1024.0;
const GB: f64 = 1024.0 * MB;
const HEAVY_BYTES_PER_ROW: f64 = 4_096.0;
const WIDE_BYTES_PER_ROW: f64 = 8_192.0;
const HEAVY_LOG_SHARE: f64 = 0.3;
const DOMINANT_LOG_SHARE: f64 = 0.5;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::LogVolume,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[Requirement::Query(QueryMeasure::LogBytes)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.log_volume.info.title"),
            description: culprit_model::t!("check.log_volume.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration.refine_role = Some(FindingRole::LogVolume);
    declaration.work = Some(culprit_model::workload::share::WorkMeasure::LogBytes);
    declaration
});

pub struct LogVolumeDiagnosis<'a> {
    policies: &'a AnalysisPolicies,
    plans: CheckPlans<'a>,
    catalog: AdmittedCatalog<'a>,
}

impl<'a> LogVolumeDiagnosis<'a> {
    pub fn bind(policies: &'a AnalysisPolicies, plans: CheckPlans<'a>, catalog: AdmittedCatalog<'a>) -> Self {
        Self { policies, plans, catalog }
    }
}

impl Diagnosis for LogVolumeDiagnosis<'_> {
    type Case<'s> = LogWrites<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(5))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        self.catalog.require_scan(scan)?;
        let usage = self.catalog.usage();
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let grammar = scan.engine().grammar();
        let observed =
            scan.application_queries().map(|(_, query)| query).filter(|query| is_write_statement(&query.text, grammar));
        let tables = OnceCell::new();
        let target = |query: &QueryStat| {
            let catalog = tables.get_or_init(|| TableCatalogIndex::build(&fields.tables, grammar));
            let plan = admitted_query_plan(query, Some(self.plans));
            let target = catalog.write_target(query, plan, &fields.server.database, grammar).ok()??;
            let unread = target.indexes(fields).any(|index| usage.proves_unused(index, fields.taken_at.as_str()));
            Some((&fields.tables[target.table], unread))
        };
        let policy = self.policies.statements_for(scan.engine());
        let compression = (policy.image_compression)(&fields.settings);
        let complete = complete_workload(workload, &fields.sources);
        let storage = scan.policy().and_then(|policy| policy.large_value_storage);
        let savings = LogSavings { compression, storage };
        Ok(cases(workload, scan.server(), scan.engine(), observed, savings, target, |q| {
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
        words(wording.query_handle_of(case.q), case, |name, value| wording.setting_change(name, value))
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
    contribution: Contribution,
    /// An estimated share for uncompressed images or the recorded count.
    images: Images,
    /// How this engine keeps large values in less room.
    storage: Option<CatalogKey<'static>>,
    /// The table it changes, when it keeps an index nobody reads.
    unread_on: Option<&'s TableStat>,
    fix: LogFix<'s>,
    severity: Severity,
}

/// A log share and a row count have independent denominators. At least one must be observed.
#[derive(Clone, Copy)]
enum Contribution {
    ShareOnly(f64),
    Rows { count: f64, bytes_each: f64, share: Option<f64> },
}

impl Contribution {
    fn observed(bytes: f64, rows: Option<f64>, share: Option<f64>) -> Option<Self> {
        let share = share.filter(|value| (0.0..=1.0).contains(value));
        if let Some(count) = rows.filter(|value| value.is_finite() && *value > 0.0)
            && (bytes / count).is_finite()
        {
            return Some(Self::Rows { count, bytes_each: bytes / count, share });
        }
        share.map(Self::ShareOnly)
    }

    fn share(self) -> Option<f64> {
        match self {
            Self::ShareOnly(value) => Some(value),
            Self::Rows { share, .. } => share,
        }
    }

    fn per_row(self) -> Option<f64> {
        match self {
            Self::Rows { bytes_each, .. } => Some(bytes_each),
            Self::ShareOnly(_) => None,
        }
    }

    fn title(self, handle: &str, tense: &str, log: &str) -> String {
        let share_title = |share| {
            t!(
                "check.log_volume.title.share",
                handle = handle,
                tense = tense,
                share = format::percent(share),
                log = log
            )
        };
        match self {
            Contribution::ShareOnly(share) => share_title(share),
            Contribution::Rows { bytes_each, share: Some(share), .. } if bytes_each < HEAVY_BYTES_PER_ROW => {
                share_title(share)
            }
            Contribution::Rows { bytes_each, .. } => {
                t!(
                    "check.log_volume.title.per_row",
                    handle = handle,
                    tense = tense,
                    bytes = format::bytes(bytes_each),
                    log = log
                )
            }
        }
    }

    fn describe(self, log: &str, bytes: f64, ran: String) -> String {
        let written = format::bytes(bytes);
        match self {
            Contribution::Rows { bytes_each, share: Some(share), .. } => t!(
                "check.log_volume.summary.wrote_per_row",
                bytes = written,
                log = log,
                ran = ran,
                share = format::percent(share),
                per_row = format::bytes(bytes_each)
            ),
            Contribution::Rows { bytes_each, share: None, .. } => t!(
                "check.log_volume.summary.wrote_per_row_only",
                bytes = written,
                log = log,
                ran = ran,
                per_row = format::bytes(bytes_each)
            ),
            Contribution::ShareOnly(share) => {
                t!(
                    "check.log_volume.summary.wrote",
                    bytes = written,
                    log = log,
                    ran = ran,
                    share = format::percent(share)
                )
            }
        }
    }

    fn verify(self, workload: &Workload, log: &str, bytes: f64) -> String {
        match self {
            Self::ShareOnly(_) if workload.is_windowed() => t!("check.log_volume.verify.rescan_bytes", log = log),
            Self::ShareOnly(_) => t!(
                "check.log_volume.verify.between_scans_bytes",
                log = log,
                source = workload.source_name(),
                now = format::bytes(bytes)
            ),
            Self::Rows { share: None, .. } if workload.is_windowed() => {
                t!("check.log_volume.verify.rescan_rows", log = log)
            }
            Self::Rows { .. } if workload.is_windowed() => t!("check.log_volume.verify.rescan", log = log),
            Self::Rows { count, .. } => {
                let now = t!("check.log_volume.verify.now", bytes = format::bytes(bytes), rows = format::count(count));
                t!("check.log_volume.verify.between_scans", log = log, source = workload.source_name(), now = now)
            }
        }
    }
}

/// The full-page images recorded in a statement's write-ahead log.
#[derive(Clone, Copy)]
pub enum Images {
    /// Upper bound on the share of the log from uncompressed pages of this many bytes.
    Share {
        share: f64,
        page_bytes: f64,
    },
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

/// What this server has to write less log.
struct LogSavings {
    /// Whether it compresses the images of its pages.
    compression: Option<ImageCompression>,
    /// How it keeps large values in less room.
    storage: Option<CatalogKey<'static>>,
}

fn cases<'s>(
    workload: &'s Workload,
    server: &ServerInfo,
    engine: Engine,
    queries: impl Iterator<Item = &'s QueryStat>,
    savings: LogSavings,
    target: impl Fn(&QueryStat) -> Option<(&'s TableStat, bool)>,
    stopped: impl Fn(&QueryStat) -> bool,
) -> Vec<LogWrites<'s>> {
    let profile = engine.spec();
    let writes_wal = profile.statement_metrics().log == WriteLog::Wal;
    let compression = savings.compression.filter(|_| writes_wal);
    let page_bytes = page_bytes(profile).filter(|_| writes_wal);
    let mut cases: Vec<_> = queries
        .filter_map(|q| {
            let costs = q.costs.as_ref()?;
            let bytes = costs.log_bytes.filter(|value| value.is_finite() && *value > 0.0)?;
            let contribution = Contribution::observed(bytes, q.rows, costs.log_share)?;
            // A large share or a wide row matters only with a measured volume behind it.
            let heavy_share = contribution.share().is_some_and(|share| share >= HEAVY_LOG_SHARE)
                && workload_at_least(workload, server, profile, q, bytes, GB);
            let heavy_rows = contribution.per_row().is_some_and(|b| b >= HEAVY_BYTES_PER_ROW)
                && workload_at_least(workload, server, profile, q, bytes, 100.0 * MB);
            (heavy_share || heavy_rows).then_some((q, costs, bytes, contribution))
        })
        .map(|(q, costs, bytes, contribution)| {
            // Empty page space and compression can shrink each image. Give an
            // estimate only for uncompressed pages with a known size.
            let images = match (costs.log_full_pages, page_bytes) {
                (Some(count), Some(size)) if count > 0.0 && count * size >= 0.5 * bytes => match compression {
                    Some(ImageCompression::Disabled { .. }) => {
                        Images::Share { share: (count * size / bytes).min(1.0), page_bytes: size }
                    }
                    _ => Images::Count { count, compressed: compression == Some(ImageCompression::Enabled) },
                },
                _ => Images::None,
            };
            let busy = contribution.share().is_some_and(|share| share >= DOMINANT_LOG_SHARE)
                && workload_at_least(workload, server, profile, q, bytes, GB);
            // Wide rows of log are Medium with a volume behind them: 100 MB a day, not 100 MB over a month.
            let wide = contribution.per_row().is_some_and(|b| b >= WIDE_BYTES_PER_ROW)
                && workload_at_least(workload, server, profile, q, bytes, 100.0 * MB);
            let severity = if busy || wide { Severity::Medium } else { Severity::Low };
            // Ranked by the log it writes a day, not by the statement's share of database time: a quarter of a quiet
            // database's time spent writing a few megabytes of log a day is no log problem.
            let dated = workload_is_dated(workload, server, profile);
            let a_day = workload.rate_per_day_of(q, bytes).filter(|_| dated).unwrap_or(0.0);
            let score = base_score(severity) + (a_day / MB).max(1.0).log10().min(4.0) * 3.0;
            // The table it changes: whether its rows are mostly large values (then the log is the data itself) and
            // whether it keeps an index nobody reads (then dropping it is advice, not a guess).
            let table = target(q);
            let target = table.map(|(table, _)| table);
            let unread = table.is_some_and(|(_, unread)| unread);
            let large = target.and_then(|table| large_values(table).map(|values| (table, values)));
            let fix = if let Some((table, values)) = large {
                // Large values are logged in full: batching or dropping indexes can't shrink that (large-rows' fix can).
                LogFix::LargeValues { table, average: values.size / values.rows, share: values.large / values.size }
            } else if writes_wal {
                LogFix::Wal(match (images, compression) {
                    (Images::Share { .. }, Some(ImageCompression::Disabled { setting })) => {
                        ImagesFix::Compress { setting }
                    }
                    (_, Some(ImageCompression::Enabled)) => ImagesFix::Compressed,
                    _ => ImagesFix::Unknown,
                })
            } else if first_verb(&q.text, profile.grammar()).is_some_and(|(_, verb)| verb == "insert") {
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
                contribution,
                images,
                storage: savings.storage,
                unread_on: target.filter(|_| unread),
                fix,
                severity,
            };
            (case, score)
        })
        .collect();
    cases.sort_by(|a, b| b.1.total_cmp(&a.1));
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
    evidence.metrics = vec![number(key!("check.log_volume.metric.written"), case.bytes, Unit::Bytes)];
    if let Some(share) = case.contribution.share() {
        evidence.metrics.push(number(key!("check.log_volume.metric.share"), share, Unit::Ratio));
    }
    if let Some(bytes) = case.contribution.per_row() {
        evidence.metrics.push(number(key!("check.log_volume.metric.per_row"), bytes, Unit::Bytes));
    }
    let mut facts = FindingFacts {
        log_write: Some(FindingLogWrite { bytes: case.bytes, per_row: case.contribution.per_row() }),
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
    let LogWrites { engine, q, workload, bytes, contribution, .. } = *w;
    let writes_wal = engine.spec().statement_metrics().log == WriteLog::Wal;
    // The log by its engine's name, as the messages' `select` reads it: WAL, or the transaction log.
    let log = if writes_wal { "wal" } else { "transaction_log" };
    let mut words = Words::default();
    let handle = handle.leading_words();
    // A statement that stopped running is told in the past.
    let tense = if w.stopped { "past" } else { "present" };
    words.title = contribution.title(&handle, tense, log);
    let mut summary = vec![contribution.describe(log, bytes, workload_ran_phrase(Some(workload), q))];
    match w.images {
        Images::Share { share, page_bytes } => summary.push(t!(
            "check.log_volume.summary.images_share",
            share = format::percent(share),
            page = format::bytes(page_bytes)
        )),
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
    words.metric_labels = vec![t!("check.log_volume.metric.written")];
    if contribution.share().is_some() {
        words.metric_labels.push(t!("check.log_volume.metric.share"));
    }
    if contribution.per_row().is_some() {
        words.metric_labels.push(t!("check.log_volume.metric.per_row"));
    }
    words.fix = Some(advice(w, log, setting_change));
    words.verify = vec![contribution.verify(workload, log, bytes)];
    words
}

fn advice(
    w: &LogWrites<'_>,
    log: &str,
    setting_change: impl Fn(&str, &culprit_model::SettingValue<'_>) -> SettingChange,
) -> Fix {
    let engine = w.engine;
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
            fix.extend(w.storage.map(|key| culprit_model::i18n::t(key, &[])));
            fix.extend(drop_unread);
        }
        LogFix::Wal(images) => {
            fix.push(t!("check.log_volume.fix.batch_pages"));
            fix.extend(drop_unread);
            fix.push(match images {
                ImagesFix::Compress { setting } => {
                    let change = setting_change(setting, &engine.spec().setting_on());
                    sql = change.sql.map(culprit_model::SuggestedSql::advice);
                    match engine.spec().check_words().compress_log_images {
                        Some(word) => word(&change.how),
                        None => change.how,
                    }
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
    Fix { summary: fix.join(" "), sql, cost: None }
}

#[cfg(test)]
mod tests;
