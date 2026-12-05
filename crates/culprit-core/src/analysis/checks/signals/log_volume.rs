//! The `log-volume` check: Statements that write a large share of the WAL (PostgreSQL 13+) or transaction log (SQL Server 2017+), or many kilobytes of it per row changed. Log volume drives replication lag, backup size and checkpoints. MySQL keeps no redo bytes per statement.

use super::*;
use crate::Workload;
use crate::analysis::checks::pressure::kit::{self, ScanEvidence};
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, Requirement, query_stopped},
};
use culprit_model::{
    CheckId, Engine, EngineRefusal, Result, ServerInfo, SettingChange,
    finding::{Actionability, ElapsedTimeExplanation, FindingFacts, FindingRole},
};
use std::sync::LazyLock;

const ID: &str = "log-volume";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Queries);
    declaration.applicability =
        Applicability::Where(|engine| engine.spec().check_support().large_rows_or_log_or_planning);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration.refine_role = Some(FindingRole::LogVolume);
    declaration.requires = &[Requirement::Observed(|scan| {
        kit::assesses_all(scan, Some(crate::source_id::QUERY_COSTS), |query| {
            query
                .costs
                .as_ref()
                .and_then(|costs| costs.log_bytes)
                .is_some_and(|bytes| bytes.is_finite() && bytes >= 0.0)
        })
    })];
    declaration
});

/// A write target resolved using its admitted plan when one exists. Unused-index proof uses the native catalog.
pub(crate) struct LogTarget {
    pub table_position: usize,
    pub has_unused_index: bool,
}

pub(crate) struct LogVolumeDiagnosis<'e> {
    pub snapshot: &'e kit::ScanEvidence<&'e Snapshot>,
    pub targets: Option<&'e ScanEvidence<BTreeMap<usize, LogTarget>>>,
}

impl<'e> Diagnosis for LogVolumeDiagnosis<'e> {
    type Case<'s> = LogWrites<'e>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let snapshot = *self.snapshot.open(scan)?;
        let targets = self.targets.map(|evidence| evidence.open(scan)).transpose()?;
        let Some(workload) = snapshot.workload.as_ref() else {
            return if targets.is_none_or(BTreeMap::is_empty) {
                Ok(Vec::new())
            } else {
                Err(EngineRefusal::InvalidSource.into())
            };
        };
        if targets.is_some_and(|targets| {
            targets.iter().any(|(query, target)| {
                *query >= workload.queries.len() || target.table_position >= snapshot.tables.len()
            })
        }) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let complete = kit::complete_workload(workload, &snapshot.sources);
        let target = |query: &QueryStat| {
            let position = workload.queries.iter().position(|row| std::ptr::eq(row, query))?;
            let target = targets?.get(&position)?;
            Some((&snapshot.tables[target.table_position], target.has_unused_index))
        };
        let compression = snapshot
            .settings
            .iter()
            .find(|setting| setting.name.eq_ignore_ascii_case("wal_compression"))
            .map(|setting| wal_compressed(&setting.value));
        Ok(cases(
            workload,
            scan.server(),
            scan.engine(),
            app_queries_in(snapshot, EngineAccess::admitted(scan.engine())),
            compression,
            target,
            |query| query_stopped(workload, query, complete).is_some(),
        )
        .into_iter()
        .map(decision)
        .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, |name, value| wording.setting_change(name, value))
    }
}

culprit_check_kit::diagnose!(LogVolumeDiagnosis<'_>);

pub fn log_volume_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.log_volume.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.large_rows_or_log_or_planning),
        requires: vec![],
        description: t!("check.log_volume.info.description"),
    }
}

check!(
    LogVolumeCheck: log_volume_info, select = roster,
    decide = log_writes, policy = plans,
    render = log_volume_finding,
    case<'s> = LogWrites<'s>,
    evidence = &[Evidence::Query(QueryMeasure::LogBytes)],
);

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
    /// What full-page images are said to be: their share of the log (wal_compression known off), or their count.
    images: Images,
    /// The table it changes, when it keeps an index nobody reads.
    unread_on: Option<&'s TableStat>,
    fix: LogFix<'s>,
    severity: Severity,
}

/// The full-page images in a statement's WAL (PostgreSQL counts them, not their bytes), as the summary says them.
#[derive(Clone, Copy)]
pub enum Images {
    /// Up to this share of the log, with wal_compression off: 8 KB each is an upper bound and close to the truth.
    Share(f64),
    /// This many records, half or more of the bytes at 8 KB each; compressed or not.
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
    /// They dominate and wal_compression is off: turn it on.
    Compress,
    /// wal_compression already shrinks them.
    Compressed,
    /// It isn't known: both levers, conditionally.
    Unknown,
}

fn log_writes<'s>(snapshot: &'s Snapshot, access: EngineAccess, plans: crate::CheckPlans<'_>) -> Vec<LogWrites<'s>> {
    let Some(workload) = snapshot.workload.as_ref() else {
        return Vec::new();
    };
    let engine = access.resolved().expect("check access is admitted");
    let compression = snapshot.setting("wal_compression").map(|setting| wal_compressed(&setting.value));
    let target = |query: &QueryStat| {
        log_target(snapshot, access, plans, query)
            .map(|target| (&snapshot.tables[target.table_position], target.has_unused_index))
    };
    cases(workload, &snapshot.server, engine, app_queries_in(snapshot, access), compression, target, |query| {
        crate::analysis::all_stopped(snapshot, &[query])
    })
}

pub(crate) fn log_target(
    snapshot: &Snapshot,
    access: EngineAccess,
    plans: crate::CheckPlans<'_>,
    query: &QueryStat,
) -> Option<LogTarget> {
    let workload = snapshot.workload.as_ref()?;
    let position = workload.queries.iter().position(|row| std::ptr::eq(row, query))?;
    let plan_view = workload.queries.get(position)?.plan.as_ref().and_then(|plan| plans.plan_view(plan).ok().flatten());
    let objects =
        crate::analysis::support::write_targets_with(query, plan_view.map(|view| view.wire()), || access.grammar());
    let table_position = objects
        .into_iter()
        .find_map(|object| snapshot.tables.iter().position(|table| names_table(&object, &table.schema, &table.name)))?;
    let table = &snapshot.tables[table_position];
    let has_unused_index = snapshot
        .indexes_on(&table.schema, &table.name)
        .any(|index| crate::analysis::indexes::is_unused_in(snapshot, index, access.profile()));
    Some(LogTarget { table_position, has_unused_index })
}

fn wal_compressed(value: &str) -> bool {
    !matches!(value.trim().to_ascii_lowercase().as_str(), "off" | "false" | "0" | "no")
}

fn cases<'s>(
    workload: &'s Workload,
    server: &ServerInfo,
    engine: Engine,
    queries: impl Iterator<Item = &'s QueryStat>,
    compression: Option<bool>,
    target: impl Fn(&QueryStat) -> Option<(&'s TableStat, bool)>,
    stopped: impl Fn(&QueryStat) -> bool,
) -> Vec<LogWrites<'s>> {
    let profile = engine.spec();
    let pg = profile.statement_metrics().log == crate::WriteLog::Wal;
    let compression = compression.filter(|_| pg);
    let mut cases: Vec<_> = queries
        .filter(|q| is_write(q))
        .filter_map(|q| {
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
            (heavy_share || heavy_rows).then_some((q, costs, bytes, share, per_row))
        })
        .map(|(q, costs, bytes, share, per_row)| {
            // pg_stat_statements counts full-page images, not their bytes. A whole page is 8 KB at most: PostgreSQL
            // leaves out the empty middle of each page, and wal_compression shrinks the rest, so 8 KB each is an upper
            // bound, and close to the truth only with compression off.
            // wal_compression is off, on, or a method (pglz, lz4, zstd from 15).
            let image_count = costs.log_full_pages.filter(|n| *n > 0.0);
            let image_share =
                image_count.filter(|_| compression == Some(false)).map(|n| (n * 8_192.0 / bytes).min(1.0));
            let images = match (image_share, image_count) {
                (Some(s), _) if s >= 0.5 => Images::Share(s),
                (None, Some(n)) if pg && n * 8_192.0 >= 0.5 * bytes => {
                    Images::Count { count: n, compressed: compression == Some(true) }
                }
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
                && !crate::version_at_least(&server.version, [14, 0, 0])
                && !workload.is_windowed()
            {
                0.0
            } else {
                workload.rate_per_day_of(q, bytes).unwrap_or(0.0)
            };
            let score = base_score(severity) + (a_day / MB).max(1.0).log10().min(4.0) * 3.0;
            // The table it changes: whether its rows are mostly large values (then the log is the data itself) and
            // whether it keeps an index nobody reads (then dropping it is advice, not a guess).
            let table = target(q);
            let target = table.map(|(table, _)| table);
            let unread = table.is_some_and(|(_, unread)| unread);
            let large = target.and_then(|t| large_values(t).map(|(average, share)| (t, average, share)));
            let fix = if let Some((table, average, share)) = large {
                // Large values are logged in full: batching or dropping indexes can't shrink that (large-rows' fix can).
                LogFix::LargeValues { table, average, share }
            } else if pg {
                // wal_compression only where it is known to be off; on or unknown, the checkpoint interval is the lever.
                LogFix::Wal(match (image_share.filter(|s| *s >= 0.5), compression) {
                    (Some(_), _) => ImagesFix::Compress,
                    (None, Some(true)) => ImagesFix::Compressed,
                    (None, _) => ImagesFix::Unknown,
                })
            } else if first_verb(main_statement(&q.text)).is_some_and(|(_, v)| v == "insert") {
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
    let mut evidence = kit::statement_evidence(case.workload, q, case.severity);
    evidence.impact.score = ScoreBasis::Explicit(case.score);
    evidence.metrics = vec![
        kit::number(key!("check.log_volume.metric.written"), case.bytes, Unit::Bytes),
        kit::number(key!("check.log_volume.metric.share"), case.share, Unit::Ratio),
    ];
    if let Some(bytes) = case.per_row {
        evidence.metrics.push(kit::number(key!("check.log_volume.metric.per_row"), bytes, Unit::Bytes));
    }
    let mut facts = FindingFacts {
        log_write: Some(crate::FindingLogWrite { bytes: case.bytes, per_row: case.per_row }),
        ..Default::default()
    };
    facts.advice.running_totals_explained = !case.workload.is_windowed();
    Decision {
        subject_key: q.id.clone(),
        subject: subject(SubjectKind::Query, &q.id),
        evidence,
        facts,
        rate_basis: RateBasis::ObservedTotal,
        tense: if case.stopped { Tense::Historical } else { Tense::Current },
        case,
    }
}

fn words(w: &LogWrites<'_>, setting_change: impl Fn(&str, &str) -> SettingChange) -> Words {
    let LogWrites { engine, q, workload, bytes, share, per_row, .. } = *w;
    let pg = engine.spec().statement_metrics().log == crate::WriteLog::Wal;
    // The log by its engine's name, as the messages' `select` reads it: WAL, or the transaction log.
    let log = if pg { "wal" } else { "transaction_log" };
    let mut words = Words::default();
    let handle = capitalize(&query_handle(q));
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
                ImagesFix::Compress => {
                    let change = setting_change("wal_compression", "on");
                    sql = change.sql;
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

fn log_volume_finding(snapshot: &Snapshot, case: LogWrites<'_>) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case, |name, value| setting_change_in(&snapshot.server, name, value, case.engine.spec()));
    let last_seen = case.q.last_seen.clone();
    let mut finding = kit::legacy(&DECLARATION, decision(case), verdict, words);
    finding.last_seen = last_seen;
    finding
}
