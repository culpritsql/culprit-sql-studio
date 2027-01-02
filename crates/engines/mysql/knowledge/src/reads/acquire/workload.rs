//! Statement digests, slow-log fallback, samples and safe estimated plan capture.
use super::{digest_status::ServerDigestStatus, native_plan::MysqlPlan};
use crate::reads::session::Value;
use crate::{
    names::Names,
    probe::Probe,
    reads::acquire::fingerprint::{fingerprint, matches_digest},
    reads::acquire::slowlog,
    reads::session::{Rec, explain_one, query, query_one, query_with},
    reads::{
        Flavor,
        session::{Scope, SessionHost, TAG},
    },
};
use culprit_model::format::{epoch_seconds, iso_from_epoch};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::key;
use culprit_model::plan::PlanKind;
use culprit_model::{
    Error, Result, Source, UtcInstant,
    snapshot_options::SnapshotOptions,
    waits::WaitStat,
    workload::{QueryStat, Spread, Workload},
};
use culprit_protocol::SettledSession;
use std::collections::{BTreeSet, HashMap};

pub struct CollectedWorkload {
    pub statement_work: Option<crate::scan::statement_outcomes::StatementOutcomeRead>,
    pub workload: Workload,
    /// Waits the workload source measured itself (the slow query log's lock time), for servers without wait totals.
    pub waits: Vec<WaitStat>,
    pub notes: Vec<(&'static str, Message)>,
    /// What failed beside the workload itself, and why. The scan records each as a gap.
    pub unread: Vec<(Source, Error)>,
    /// Why no statement could be planned and what would change that, when none was.
    pub no_plans: Option<(Message, Option<Message>)>,
}

struct Digest {
    stat: QueryStat,
    sample: Option<String>,
    /// Where `sample` came from, said on the plan made from it.
    sample_from: SampleFrom,
    rows_examined: f64,
}

impl Digest {
    /// Whether its statement ran. MySQL 9.7 also has a digest for the preparing and one for the forgetting of a statement.
    /// They take time of the server, but they are no runs.
    fn has_run(&self) -> bool {
        crate::digest_text::word_and_statement(&self.stat.text).0.is_empty()
    }

    fn runs(&self) -> f64 {
        if self.has_run() { self.stat.executions } else { 0.0 }
    }
}

use culprit_model::plan_facts::PlanSampleSource as SampleFrom;

const PICOS_PER_MS: f64 = 1e9;

use crate::reads::native::runtime_distributions as distributions;

pub(super) async fn collect_workload(
    conn: &mut impl crate::reads::session::QueryRead,
    host: &std::sync::Arc<impl SessionHost>,
    probe: &Probe,
    options: &SnapshotOptions,
    status: &ServerDigestStatus,
) -> Result<Option<CollectedWorkload>> {
    if !probe.performance_schema {
        return match probe.slow_log_table() {
            true => slow_log_workload(conn, host, probe, options).await,
            false => Ok(None),
        };
    }
    let available = crate::reads::native::statements::columns(conn).await?;
    let has = |column: &str| available.contains(column);
    let sql = crate::workload::digest_query(&available);
    let names = probe.names();
    let mut native_rows = query_with(conn, &sql, vec![Value::from(names.of_statements()?)]).await?;
    names.as_in_the_catalog(&mut native_rows, &["schema_name"])?;
    let rows = native_rows
        .iter()
        .filter(|r| {
            !r.text("query_sample_text").is_some_and(|s| {
                culprit_model::workload::StatementOrigin::from_sql_for_grammar(&s, host.owner().grammar())
                    .0
                    .is_culprit()
            })
        })
        .collect::<Vec<_>>();
    let statement_work = crate::reads::native::statements::read_outcomes(
        &rows,
        &available,
        culprit_model::DatabaseIdentity::server(
            crate::ID,
            &probe.database,
            host.target().host,
            host.target().port,
            None,
        ),
    )?;
    let cpu_enabled = has("SUM_CPU_TIME") && status.cpu_enabled;
    let all: Vec<Digest> = rows.iter().map(|r| digest(r, cpu_enabled, &available)).collect::<Result<_>>()?;
    drop(rows);
    drop(native_rows);
    let total_time_ms: f64 = all.iter().map(|d| d.stat.total_time_ms).sum();
    let total_cpu_ms = cpu_total(&all, cpu_enabled);
    let total_executions: f64 = all.iter().map(Digest::runs).sum();
    let query_count = all.iter().filter(|digest| digest.has_run()).count() as f64;
    let window_start = all
        .iter()
        .filter_map(|d| UtcInstant::parse(d.stat.first_seen.as_deref()?).ok())
        .min()
        .map(UtcInstant::into_string)
        .or(probe.started_at.clone());
    let window_hours =
        window_start.as_deref().and_then(|start| hours_between(start, &probe.now)).map(|hours| hours.max(1.0 / 60.0));

    let mut kept = select_top(all, options.top_queries as usize);
    attach_histograms(conn, names, &mut kept).await;
    let mut notes = Vec::new();
    if kept
        .iter()
        .filter_map(|digest| digest.stat.spread.as_ref())
        .flat_map(|spread| &spread.distributions)
        .any(|observed| !observed.is_usable())
    {
        notes.push(("workload", culprit_model::message!("provider.mysql.workload.distributions_partial")));
    }
    let mut no_plans = None;
    let mut unread = Vec::new();
    if !kept.is_empty() && options.plans > 0 {
        let limit = options.plans as usize;
        let planned_part = limit.min(kept.len());
        let samples = attach_samples(conn, probe, options, &mut kept[..planned_part], host.owner().grammar()).await;
        unread.extend(samples.err().map(|error| (crate::reads::sources::SAMPLE_STATEMENTS, error)));
        let outcome = attach_plans(host, &probe.database, &mut kept, limit).await;
        if let Some(message) = outcome.note() {
            notes.push(("plans", message));
        }
        if outcome.planned == 0 {
            no_plans = Some(no_plans_reason(conn, probe, has("QUERY_SAMPLE_TEXT")).await);
        }
    }
    let queries = kept.into_iter().map(|d| d.stat).collect();
    notes.extend(digests_full(status.untracked_ms).map(|note| ("workload", note)));
    Ok(Some(CollectedWorkload {
        statement_work: Some(statement_work),
        waits: Vec::new(),
        workload: Workload {
            population: None,
            population_catalog: None,
            source_label: None,
            counter_set: None,
            eviction_rounds: None,
            history_inputs: Vec::new(),
            source: "performance_schema".into(),
            kind: Some(culprit_model::WorkloadKind::PerformanceSchema),
            windowed: false,
            window_start,
            window_end: Some(probe.now.clone()),
            window_hours,
            total_time_ms,
            total_cpu_ms,
            total_executions,
            query_count,
            recorded_totals: None,
            contributors: None,
            queries,
            timeline: None,
            untracked_time_ms: status.time_without_a_digest(),
            hourly_time_ms: None,
            min_logged_ms: None,
            log: None,
        },
        notes,
        unread,
        no_plans,
    }))
}

/// The note on statement time (`ms`) performance_schema couldn't keep per digest.
fn digests_full(untracked_ms: Option<f64>) -> Option<Message> {
    let ms = untracked_ms.filter(|ms| *ms > 0.0)?;
    Some(culprit_model::message!("provider.mysql.workload.digests_full", time = MessageValue::Duration(ms)))
}

/// Enabled instrumentation can measure zero. A missing row value makes the total unknown.
fn cpu_total(digests: &[Digest], enabled: bool) -> Option<f64> {
    if !enabled || digests.is_empty() {
        return None;
    }
    digests.iter().map(|digest| digest.stat.cpu_time_ms).sum()
}

/// Statements recorded in the slow query log table over the scan window, grouped by shape.
async fn slow_log_workload(
    conn: &mut impl crate::reads::session::QueryRead,
    host: &std::sync::Arc<impl SessionHost>,
    probe: &Probe,
    options: &SnapshotOptions,
) -> Result<Option<CollectedWorkload>> {
    let now = culprit_model::period::epoch(&probe.now).ok_or_else(crate::reads::native::invalid)?;
    let since = iso_from_epoch(now - f64::from(options.window_in_minutes()) * 60.0);
    let (runs, truncated) = slowlog::read_runs(conn, probe.names(), &since, Some(&probe.now)).await?;
    if runs.is_empty() {
        return Ok(None);
    }
    let collected = slowlog::workload(
        &runs,
        &since,
        &probe.now,
        probe.long_query_time,
        options.top_queries as usize,
        truncated,
        host.owner().grammar(),
    );
    let samples: HashMap<String, String> = collected.samples.into_iter().collect();
    let mut kept: Vec<Digest> = collected
        .workload
        .queries
        .iter()
        .map(|q| Digest {
            sample: samples.get(&q.id).cloned(),
            sample_from: SampleFrom::SlowLog,
            rows_examined: 0.0,
            stat: q.clone(),
        })
        .collect();
    let mut notes = vec![("workload", collected.threshold_note)];
    let mut no_plans = None;
    if options.plans > 0 {
        let outcome = attach_plans(host, &probe.database, &mut kept, options.plans as usize).await;
        if let Some(message) = outcome.note() {
            notes.push(("plans", message));
        }
        if outcome.planned == 0 {
            no_plans = Some((no_logged_plans(), None));
        }
    }
    let mut workload = collected.workload;
    workload.queries = kept.into_iter().map(|d| d.stat).collect();
    let waits = slowlog::lock_waits(collected.lock_ms);
    Ok(Some(CollectedWorkload { statement_work: None, workload, waits, notes, unread: Vec::new(), no_plans }))
}

fn digest(r: &Rec, has_cpu: bool, columns: &BTreeSet<String>) -> Result<Digest> {
    let ms = |key: &str| r.number(key).map(|p| p / PICOS_PER_MS);
    let executions = r.number("calls").unwrap_or(0.0);
    let total = r.number("total_ps").unwrap_or(0.0) / PICOS_PER_MS;
    let digest = r.string("digest");
    let lock_ms = crate::reads::native::statements::lock_time_ms(r)?;
    Ok(Digest {
        stat: QueryStat {
            recompile_on_execution: None,
            text_is_cut: false,
            native_identity: None,
            native_plan_identity: None,
            statement: None,
            plan_history: None,
            variant_family: None,
            resolved_write_target: None,
            requests: None,
            id: digest.chars().take(16).collect(),
            query_hash: Some(digest),
            text: crate::digest_text::that_ran(&r.string("digest_text")).to_owned(),
            parameters: None,
            object_name: None,
            executions,
            total_time_ms: total,
            mean_time_ms: if executions > 0.0 { total / executions } else { 0.0 },
            max_time_ms: r.number("max_ps").map(|p| p / PICOS_PER_MS),
            stddev_time_ms: None,
            cpu_time_ms: if has_cpu { r.unsigned("sum_cpu_time")?.map(|p| p as f64 / PICOS_PER_MS) } else { None },
            rows: r.number("rows_sent"),
            logical_reads: r.number("rows_examined"),
            physical_reads: None,
            temporary_work: crate::reads::native::statements::temporary_work(r, columns)?,
            first_seen: r.text("first_seen"),
            last_seen: r.text("last_seen"),
            plans: Vec::new(),
            plan: None,
            waits: crate::reads::native::statements::lock_waits(lock_ms),
            waits_coverage: None,
            trend: None,
            // Percentiles exist from 8.0.31; the histogram, attached later, from 8.0.19.
            spread: Some(Spread {
                min_ms: ms("min_ps"),
                distributions: distributions::summary(r).into_iter().collect(),
                lock_ms,
            }),
            costs: None,
            // `rows` is what the statement sent back (none for an UPDATE); this is what it changed.
            rows_affected: r.number("sum_rows_affected"),
            plan_id: None,
        },
        sample: r.text("query_sample_text"),
        sample_from: SampleFrom::Digest,
        rows_examined: r.number("rows_examined").unwrap_or(0.0),
    })
}

/// MySQL 8.0.19+ keeps a run-time histogram per digest: enough to tell a long tail from a uniformly slow statement.
/// Older servers have no histogram table; the spread then shows fastest, average and slowest only.
async fn attach_histograms(conn: &mut impl crate::reads::session::QueryRead, names: Names<'_>, kept: &mut [Digest]) {
    let digests: Vec<String> = kept.iter().filter_map(|d| d.stat.query_hash.clone()).collect();
    if digests.is_empty() {
        return;
    }
    let mut by_digest = match distributions::read_histograms(conn, names, &digests, distributions::MAX_TOTAL_BINS).await
    {
        Ok(observations) => observations.into_iter().map(|point| (point.digest, point.distribution)).collect(),
        Err(_) => {
            distributions::unavailable(&digests, culprit_model::workload::RuntimeDistributionIssue::ReadUnavailable)
        }
    };
    for d in kept.iter_mut() {
        let Some(observed) = d.stat.query_hash.as_ref().and_then(|h| by_digest.remove(h)) else { continue };
        let spread = d.stat.spread.get_or_insert_with(Spread::default);
        spread.distributions.push(observed);
    }
}

/// Keep the heaviest digests by time, plus the heaviest by executions and rows examined, so chatty and scan-heavy
/// statements are not crowded out. The result is ordered by time, heaviest first.
fn select_top(all: Vec<Digest>, limit: usize) -> Vec<Digest> {
    if limit == 0 || all.is_empty() {
        return Vec::new();
    }
    let ranked = |key: &dyn Fn(&Digest) -> f64| -> Vec<usize> {
        let mut idx: Vec<usize> = (0..all.len()).collect();
        idx.sort_by(|&a, &b| key(&all[b]).total_cmp(&key(&all[a])));
        idx
    };
    let by_time = ranked(&|d| d.stat.total_time_ms);
    let by_calls = ranked(&Digest::runs);
    let by_examined = ranked(&|d| d.rows_examined);
    let other = (limit / 4).max(1);
    let mut chosen: Vec<usize> = Vec::new();
    let candidates = by_time
        .iter()
        .take(limit.saturating_sub(2 * other).max(1))
        .chain(by_calls.iter().take(other))
        .chain(by_examined.iter().take(other))
        .chain(by_time.iter());
    for &i in candidates {
        if chosen.len() >= limit {
            break;
        }
        if !chosen.contains(&i) {
            chosen.push(i);
        }
    }
    let mut kept: Vec<Digest> =
        all.into_iter().enumerate().filter(|(i, _)| chosen.contains(i)).map(|(_, d)| d).collect();
    kept.sort_by(|a, b| b.stat.total_time_ms.total_cmp(&a.stat.total_time_ms));
    kept
}

fn plannable(sample: &str) -> bool {
    let trimmed = sample.trim_start().trim_start_matches('(').trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let starts = ["select", "with", "table "].iter().any(|k| lower.starts_with(k));
    // A sample cut at performance_schema_max_sql_text_length, or a server-side prepared statement, can't be planned.
    starts && !trimmed.ends_with("...") && !trimmed.contains(" ?") && !trimmed.contains("=?")
}

#[derive(Default)]
struct PlanOutcome {
    planned: usize,
    /// Reads the server kept no text for.
    no_text: usize,
    /// Reads whose text was cut short or prepared with placeholders.
    unusable: usize,
    /// Statements that change data (or aren't queries): Culprit plans reads only.
    not_reads: usize,
    /// Samples whose values matched nothing, so MySQL showed no operators ("no matching row in const table").
    empty: usize,
    failed: usize,
    error: Option<String>,
}

impl PlanOutcome {
    fn note(&self) -> Option<Message> {
        if let Some(error) = &self.error {
            return Some(culprit_model::message!("provider.mysql.plans.no_session", error = error));
        }
        // Each statement that couldn't be planned, by why: (its message, how many).
        let problems: Vec<Message> = [
            (key!("provider.mysql.plans.problem.no_text"), self.no_text),
            (key!("provider.mysql.plans.problem.unusable"), self.unusable),
            (key!("provider.mysql.plans.problem.matched_no_rows"), self.empty),
            (key!("provider.mysql.plans.problem.failed"), self.failed),
        ]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(key, n)| Message::catalog(key, &[("n", n.into()), ("count", MessageValue::Digits(n.to_string()))]))
        .collect();
        // The reasons, each a clause of its own, listed as the language lists them ("a, b, c").
        let problems = problems
            .into_iter()
            .rev()
            .reduce(|rest, first| culprit_model::message!("common.list.more", first = first, rest = rest))?;
        Some(culprit_model::message!(
            "provider.mysql.plans.planned",
            n = self.planned,
            count = MessageValue::Digits(self.planned.to_string()),
            problems = problems
        ))
    }
}

/// Whether a statement is a query Culprit would plan (by its digest text or a sample).
fn reads_shape(text: &str) -> bool {
    let lower = text.trim_start().trim_start_matches('(').trim_start().to_ascii_lowercase();
    ["select", "with", "table "].iter().any(|k| lower.starts_with(k))
}

async fn attach_plans(
    host: &std::sync::Arc<impl SessionHost>,
    database: &str,
    queries: &mut [Digest],
    limit: usize,
) -> PlanOutcome {
    let mut outcome = PlanOutcome::default();
    let mut conn = host.application(Scope::Database);
    // Initializes/version-checks inside the native owner before selecting flavor-specific setup.
    if let Err(error) = query_one(&mut conn, crate::lock_capture::VERSION_SQL).await {
        let shutdown = conn.settle_session().await;
        outcome.error = Some(if shutdown == culprit_protocol::SourceShutdown::Unconfirmed {
            culprit_protocol::CollectionStop::CancellationUnconfirmed.error().message
        } else {
            error.message
        });
        return outcome;
    }
    for digest in queries.iter_mut().take(limit) {
        // Sample text was written by whoever ran the statement: it must lex as exactly one statement, and EXPLAIN goes
        // through a prepared statement, which can't hold a second one.
        let sample = digest.sample.as_deref().filter(|s| plannable(s));
        let Some(sample) =
            sample.and_then(|s| culprit_model::sql::single_statement_for_grammar(s, host.owner().grammar()).ok())
        else {
            match (&digest.sample, reads_shape(&digest.stat.text)) {
                (_, false) => outcome.not_reads += 1,
                (None, true) => outcome.no_text += 1,
                (Some(_), true) => outcome.unusable += 1,
            }
            continue;
        };
        let sql = crate::workload::explain_estimated_sql(sample);
        match explain_one(&mut conn, &sql).await {
            Ok(Some(row)) => {
                let json = row.text("explain").or_else(|| row.first_text()).unwrap_or_default();
                match sample_plan(&json, sample, database, &digest.stat.text, host.owner().plan_policy()) {
                    // Nothing under the query block: the sample's values matched no row and MySQL stopped there. An
                    // empty diagram would read as "this query does nothing"; say why instead.
                    Ok(plan) if plan.root.children.is_empty() => outcome.empty += 1,
                    Ok(mut plan) => {
                        let annotated = plan.edit_portable(|plan| {
                            if let Some(version) = host.version() {
                                plan.facts.server_version = Some(version.to_string());
                                plan.props.insert("server_version".into(), version.to_string());
                            }
                            // The same JSON can come from either flavor. Keep its source on the plan.
                            if host.flavor() == Flavor::Mariadb {
                                plan.facts.flavor = Some("MariaDB".into());
                                plan.props.insert("flavor".into(), "MariaDB".into());
                            }
                            plan.facts.sample_source = Some(digest.sample_from);
                            Ok(())
                        });
                        if annotated.is_err() {
                            outcome.failed += 1;
                            continue;
                        }
                        plan.render_recorded_messages();
                        digest.stat.plan = Some(plan.into_parts().0);
                        outcome.planned += 1;
                    }
                    Err(_) => outcome.failed += 1,
                }
            }
            _ => outcome.failed += 1,
        }
    }
    if conn.settle_session().await == culprit_protocol::SourceShutdown::Unconfirmed {
        for digest in queries.iter_mut().take(limit) {
            digest.stat.plan = None;
        }
        outcome.planned = 0;
        outcome.error = Some(culprit_protocol::CollectionStop::CancellationUnconfirmed.error().message);
    }
    outcome
}

/// The plan of a captured sample, kept without the sample's values. A sample is someone else's real statement (an
/// email, a token, an id in a WHERE clause) and MySQL copies its literals into the plan's conditions and JSON; the
/// report, the UI and coding agents get the digest's text and a plan whose literals are placeholders. LIKE patterns
/// keep their wildcard shape (`'%?'`), so a leading wildcard is still visible. One number is kept: the row count of
/// the sample's LIMIT where the digest writes `LIMIT ?` ([`culprit_plans::insights::LIMIT_ROWS`]), the statement's
/// shape rather than its data, so rows returned can be weighed against it.
fn sample_plan(
    json: &str,
    sample: &str,
    database: &str,
    digest_text: &str,
    policy: culprit_model::PlanPolicy,
) -> Result<MysqlPlan> {
    let plan =
        crate::reads::acquire::native_plan::parse_in(json, PlanKind::Estimated, Some(sample), Some(database), policy)?;
    let mut clean = crate::reads::acquire::native_plan::redact(&plan)?;
    clean.edit_portable(|clean| {
        clean.raw = plan.raw.as_deref().map(|raw| {
            culprit_model::plan::redact_json_plan_for_policy(raw, &policy)
                .unwrap_or_else(|| culprit_model::plan::redact_text_plan_for_policy(raw, &policy))
                .into()
        });
        clean.statement = Some(digest_text.to_string());
        if culprit_model::sql::has_limit_for_grammar(digest_text, policy.grammar())
            && culprit_model::sql::limit_count_for_grammar(digest_text, policy.grammar()).is_none()
            && let Some(rows) = culprit_model::sql::limit_count_for_grammar(sample, policy.grammar())
        {
            clean.facts.sample_limit_rows = culprit_model::plan::facts::nonnegative(rows);
            clean.props.insert(culprit_plans::insights::LIMIT_ROWS.into(), rows.to_string());
        }
        Ok(())
    })?;
    Ok(clean)
}

/// Statement text to plan each digest by. MySQL 8 keeps a sample per digest; MariaDB (and older MySQL) only keep the
/// statements in the history tables, and the slow query log table has real statements of the same shape. An error says
/// that one of them couldn't be read: a statement without a sample may then have one.
async fn attach_samples(
    conn: &mut impl crate::reads::session::QueryRead,
    probe: &Probe,
    options: &SnapshotOptions,
    kept: &mut [Digest],
    grammar: &culprit_model::dialect::GrammarProfile,
) -> Result<()> {
    let mut read = Ok(());
    let wanted = |d: &Digest| reads_shape(&d.stat.text) && !d.sample.as_deref().is_some_and(plannable);
    let digests: Vec<String> = kept.iter().filter(|d| wanted(d)).filter_map(|d| d.stat.query_hash.clone()).collect();
    if !digests.is_empty() {
        let mut found: HashMap<String, String> = HashMap::new();
        for table in crate::workload::SAMPLE_HISTORY_TABLES {
            let sql = crate::workload::sample_history_sql(table, digests.len());
            let mut params = vec![Value::from(probe.names().of_statements()?)];
            params.extend(digests.iter().cloned().map(Value::from));
            let rows = match query_with(conn, &sql, params).await {
                Ok(rows) => rows,
                Err(error) => {
                    read = read.and(Err(error));
                    continue;
                }
            };
            for r in rows {
                if let (Some(digest), Some(text)) = (r.text("digest"), r.text("sql_text"))
                    && !text.contains(TAG)
                    && plannable(&text)
                {
                    found.entry(digest).or_insert(text);
                }
            }
        }
        for d in kept.iter_mut().filter(|d| wanted(d)) {
            if let Some(text) = d.stat.query_hash.as_ref().and_then(|h| found.remove(h)) {
                d.sample = Some(text);
                d.sample_from = SampleFrom::History;
            }
        }
    }
    if probe.slow_log_table() && kept.iter().any(&wanted) {
        let now = culprit_model::period::epoch(&probe.now).unwrap_or(0.0);
        let since = iso_from_epoch(now - f64::from(options.window_in_minutes()) * 60.0);
        let runs = match slowlog::read(conn, probe.names(), &since, None).await {
            Ok(runs) => runs,
            Err(error) => return read.and(Err(error)),
        };
        let keyed: Vec<(String, &str)> =
            runs.iter().map(|r| (fingerprint(&r.sql, grammar).key, r.sql.as_str())).collect();
        for d in kept.iter_mut().filter(|d| wanted(d)) {
            if let Some((_, text)) =
                keyed.iter().find(|(key, text)| plannable(text) && matches_digest(key, &d.stat.text, grammar))
            {
                d.sample = Some(text.to_string());
                d.sample_from = SampleFrom::SlowLog;
            }
        }
    }
    read
}

/// Why nothing could be planned, and the change that would let Culprit plan statements. `sample_text`: the digest
/// table keeps a sample statement per digest (MySQL 8.0.3+); without it the statement history is the only text.
async fn no_plans_reason(
    conn: &mut impl crate::reads::session::QueryRead,
    probe: &Probe,
    sample_text: bool,
) -> (Message, Option<Message>) {
    // The history tables fill only under the current-statement consumer.
    let consumers_off = match query(conn, crate::workload::DISABLED_STATEMENT_CONSUMERS_SQL).await {
        Ok(off) => Some(!off.is_empty()),
        Err(_) => None,
    };
    crate::workload::no_plans_words(probe.flavor, sample_text, consumers_off)
}

/// Why no logged statement could be planned.
fn no_logged_plans() -> Message {
    culprit_model::message!("provider.mysql.plans.none_logged")
}

#[cfg(test)]
use crate::workload::no_plans_words;

/// Hours between two RFC 3339 UTC timestamps.
fn hours_between(start: &str, end: &str) -> Option<f64> {
    Some((epoch_seconds(end)? - epoch_seconds(start)?) / 3600.0)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn native_digest(lock_time: Value) -> Rec {
        native_digest_with_temporary(lock_time, None)
    }

    fn native_digest_with_temporary(lock_time: Value, temporary: Option<[Value; 3]>) -> Rec {
        let mut values = vec![
            ("digest", Value::from("0123456789abcdef0123456789abcdef")),
            ("schema_name", Value::from("shop")),
            ("observed_at", Value::from("2026-11-13T08:00:00.123456Z")),
            ("calls", Value::UInt(2)),
            ("COUNT_STAR", Value::UInt(2)),
            ("total_ps", Value::UInt(1_000_000_000)),
            ("SUM_TIMER_WAIT", Value::UInt(1_000_000_000)),
            (crate::reads::native::statements::LOCK_TIME_COLUMN, lock_time),
        ];
        if let Some([created, disk, passes]) = temporary {
            values.extend([
                ("SUM_CREATED_TMP_TABLES", created),
                ("SUM_CREATED_TMP_DISK_TABLES", disk),
                ("SUM_SORT_MERGE_PASSES", passes),
            ]);
        }
        Rec::from_values(values)
    }

    #[test]
    fn a_table_of_digests_that_kept_everything_needs_no_note() {
        assert!(digests_full(None).is_none() && digests_full(Some(0.0)).is_none());
        assert!(digests_full(Some(0.5)).is_some());
    }

    fn temporary_layout() -> crate::reads::native::statements::Layout {
        crate::reads::native::statements::Layout {
            columns: [
                "SCHEMA_NAME",
                "DIGEST",
                "DIGEST_TEXT",
                "COUNT_STAR",
                "SUM_TIMER_WAIT",
                "SUM_CREATED_TMP_TABLES",
                "SUM_CREATED_TMP_DISK_TABLES",
                "SUM_SORT_MERGE_PASSES",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            cpu_enabled: false,
            digest_enabled: true,
        }
    }

    #[test]
    fn scan_and_export_preserve_exact_native_table_and_sort_counts_without_converting_them_to_bytes_or_time() {
        use culprit_model::{
            Counter,
            runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
            workload::StatementTemporaryWork,
        };
        let row = native_digest_with_temporary(
            Value::Null,
            Some([Value::UInt(u64::MAX), Value::UInt(0), Value::from("9007199254740993")]),
        );
        let layout = temporary_layout();
        let q = super::digest(&row, false, &layout.columns).unwrap().stat;
        assert_eq!(
            q.temporary_work,
            Some(StatementTemporaryWork::TableCreation {
                source: crate::reads::native::statements::SOURCE.into(),
                created_tables: Some(Counter::new(u64::MAX)),
                disk_tables: Some(Counter::new(0)),
                sort_merge_passes: Some(Counter::new(9_007_199_254_740_993)),
            })
        );
        let exported = crate::reads::native::statements::counters(&row, &layout, "shop").unwrap();
        for (key, expected) in [
            (RuntimeMetricKey::TemporaryTables, u64::MAX),
            (RuntimeMetricKey::TemporaryDiskTables, 0),
            (RuntimeMetricKey::SortMergePasses, 9_007_199_254_740_993),
        ] {
            let counter = exported.totals.iter().find(|counter| counter.key == key).unwrap();
            assert_eq!(counter.unit, RuntimeMetricUnit::Count);
            assert_eq!(counter.total, MeasurementValue::count(expected));
        }
        assert!(q.costs.is_none(), "a count does not establish spill time or allocation size");
    }

    #[test]
    fn nullable_and_unavailable_temp_fields_stay_distinct_from_native_zero_in_scan_and_export() {
        use culprit_model::{
            Counter,
            runtime_measurement::{MeasurementValue, RuntimeMetricKey},
            workload::StatementTemporaryWork,
        };
        let layout = temporary_layout();
        let row = native_digest_with_temporary(Value::Null, Some([Value::UInt(0), Value::Null, Value::Null]));
        let q = super::digest(&row, false, &layout.columns).unwrap().stat;
        assert_eq!(
            q.temporary_work,
            Some(StatementTemporaryWork::TableCreation {
                source: crate::reads::native::statements::SOURCE.into(),
                created_tables: Some(Counter::new(0)),
                disk_tables: None,
                sort_merge_passes: None,
            })
        );
        let exported = crate::reads::native::statements::counters(&row, &layout, "shop").unwrap();
        assert!(
            exported.totals.iter().any(|counter| counter.key == RuntimeMetricKey::TemporaryTables
                && counter.total == MeasurementValue::count(0))
        );
        assert!(!exported.totals.iter().any(|counter| matches!(
            counter.key,
            RuntimeMetricKey::TemporaryDiskTables | RuntimeMetricKey::SortMergePasses
        )));

        let unknown = native_digest_with_temporary(Value::Null, Some([Value::Null, Value::Null, Value::Null]));
        assert!(super::digest(&unknown, false, &layout.columns).unwrap().stat.temporary_work.is_none());
        let mut unsupported = layout;
        unsupported
            .columns
            .retain(|column| !column.starts_with("SUM_CREATED_TMP_") && column != "SUM_SORT_MERGE_PASSES");
        let no_fields = native_digest(Value::Null);
        assert!(super::digest(&no_fields, false, &unsupported.columns).unwrap().stat.temporary_work.is_none());
        assert!(
            crate::reads::native::statements::counters(&no_fields, &unsupported, "shop").unwrap().totals.iter().all(
                |counter| !matches!(
                    counter.key,
                    RuntimeMetricKey::TemporaryTables
                        | RuntimeMetricKey::TemporaryDiskTables
                        | RuntimeMetricKey::SortMergePasses
                )
            )
        );
    }

    #[test]
    fn malformed_or_missing_selected_native_temp_fields_cannot_become_zero_or_partial_success() {
        let layout = temporary_layout();
        for value in
            [Value::Int(-1), Value::Double(3.0), Value::from("not-a-counter"), Value::from("18446744073709551616")]
        {
            let row = native_digest_with_temporary(Value::Null, Some([Value::UInt(1), value, Value::UInt(0)]));
            assert!(super::digest(&row, false, &layout.columns).is_err());
            assert!(crate::reads::native::statements::counters(&row, &layout, "shop").is_err());
        }
        let missing = native_digest(Value::Null);
        assert!(super::digest(&missing, false, &layout.columns).is_err());
        assert!(crate::reads::native::statements::counters(&missing, &layout, "shop").is_err());
    }

    #[test]
    fn scan_and_counter_projections_share_native_temp_columns_and_unsupported_columns_are_explicitly_null() {
        use crate::{digest_history::DigestList, reads::native::statements};
        let mut layout = temporary_layout();
        let columns = statements::temporary_projection(&layout.columns);
        assert_eq!(columns, "SUM_CREATED_TMP_TABLES,SUM_CREATED_TMP_DISK_TABLES,SUM_SORT_MERGE_PASSES");
        let scan = crate::workload::digest_query(&layout.columns);
        assert!(scan.contains(&columns));
        let counters = layout.counters_query(&DigestList::Every, 129).unwrap();
        for column in columns.split(',') {
            assert!(counters.contains(column));
        }
        assert!(
            counters.ends_with("WHERE SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST IS NOT NULL AND COUNT_STAR>0 LIMIT 129")
        );
        layout.columns.remove("SUM_CREATED_TMP_DISK_TABLES");
        assert_eq!(
            statements::temporary_projection(&layout.columns),
            "SUM_CREATED_TMP_TABLES,NULL AS SUM_CREATED_TMP_DISK_TABLES,SUM_SORT_MERGE_PASSES"
        );
        let scan = crate::workload::digest_query(&layout.columns);
        assert!(scan.contains("NULL AS SUM_CREATED_TMP_DISK_TABLES"));
        assert!(!layout.counters_query(&DigestList::Every, 129).unwrap().contains("SUM_CREATED_TMP_DISK_TABLES"));
    }

    #[test]
    fn scan_and_export_preserve_the_same_native_lock_counter_without_complete_lock_coverage() {
        use crate::reads::native::statements::{self, LOCK_TIME_COLUMN, LOCK_TIME_METRIC};
        use culprit_model::{
            runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
            waits::WaitClass,
        };
        let raw = 9_007_199_254_740_993_u64;
        let row = native_digest(Value::UInt(raw));
        let q = super::digest(&row, false, &BTreeSet::new()).unwrap().stat;
        let layout = statements::Layout {
            columns: ["SCHEMA_NAME", "DIGEST", "DIGEST_TEXT", "COUNT_STAR", "SUM_TIMER_WAIT", LOCK_TIME_COLUMN]
                .into_iter()
                .map(str::to_string)
                .collect(),
            cpu_enabled: false,
            digest_enabled: true,
        };
        let exported = statements::counters(&row, &layout, "shop").unwrap();
        let counter = exported
            .totals
            .iter()
            .find(|counter| counter.key == RuntimeMetricKey::Native(LOCK_TIME_METRIC.into()))
            .unwrap();
        assert_eq!(counter.unit, RuntimeMetricUnit::Picoseconds);
        assert_eq!(counter.total, MeasurementValue::count(raw), "export never rounds a native counter through f64");
        assert_eq!(q.spread.as_ref().unwrap().lock_ms, Some(raw as f64 / PICOS_PER_MS));
        assert_eq!(
            q.waits[0].wait_type.as_deref(),
            Some("performance_schema.events_statements_summary_by_digest.SUM_LOCK_TIME")
        );
        assert_eq!(
            q.waits[0].wait_ms,
            Some(raw as f64 / PICOS_PER_MS),
            "do not clamp a native subtotal to elapsed time"
        );
        assert_eq!(q.waits_coverage, None);
        assert_eq!(q.measured_wait_ms(WaitClass::Lock), None);
    }

    #[test]
    fn unknown_and_zero_native_lock_timers_do_not_establish_absent_row_lock_waits() {
        use culprit_model::waits::WaitClass;
        for (native, expected) in [(Value::Null, None), (Value::UInt(0), Some(0.0))] {
            let q = super::digest(&native_digest(native), false, &BTreeSet::new()).unwrap().stat;
            assert_eq!(q.spread.as_ref().unwrap().lock_ms, expected);
            assert!(q.waits.is_empty());
            assert_eq!(q.measured_wait_ms(WaitClass::Lock), None);
        }
        for malformed in
            [Value::Int(-1), Value::Double(2.0), Value::from("not-a-counter"), Value::from("18446744073709551616")]
        {
            assert!(super::digest(&native_digest(malformed), false, &BTreeSet::new()).is_err());
        }
        assert!(super::digest(&Rec::from_values(vec![]), false, &BTreeSet::new()).is_err());
    }

    fn digest(id: &str, time: f64, calls: f64, examined: f64) -> Digest {
        Digest {
            stat: QueryStat {
                recompile_on_execution: None,
                text_is_cut: false,
                native_identity: None,
                native_plan_identity: None,
                statement: None,
                plan_history: None,
                variant_family: None,
                resolved_write_target: None,
                requests: None,
                id: id.into(),
                query_hash: None,
                text: String::new(),
                parameters: None,
                object_name: None,
                executions: calls,
                total_time_ms: time,
                mean_time_ms: 0.0,
                max_time_ms: None,
                stddev_time_ms: None,
                cpu_time_ms: None,
                rows: None,
                logical_reads: Some(examined),
                physical_reads: None,
                temporary_work: None,
                first_seen: None,
                last_seen: None,
                plans: Vec::new(),
                plan: None,
                waits: Vec::new(),
                waits_coverage: None,
                trend: None,
                spread: None,
                costs: None,
                rows_affected: None,
                plan_id: None,
            },
            sample: None,
            sample_from: SampleFrom::Digest,
            rows_examined: examined,
        }
    }

    pub(in crate::reads::acquire) fn recorded(query_hash: &str) -> QueryStat {
        QueryStat { query_hash: Some(query_hash.into()), ..digest(query_hash, 1.0, 1.0, 1.0).stat }
    }

    fn no_plans_said(flavor: Flavor, sample_text: bool, consumers_off: Option<bool>) -> (String, Option<String>) {
        let (reason, fix) = no_plans_words(flavor, sample_text, consumers_off);
        let said = |message: Message| {
            let shown = message.shared(culprit_mysql_portable::PROFILE.grammar()).unwrap();
            assert_eq!(shown.render(), message.render(), "a shared copy hides nothing of our advice");
            message.render()
        };
        (said(reason), fix.map(said))
    }

    #[test]
    fn a_plan_says_which_run_it_was_planned_from() {
        // performance_schema keeps a digest's slowest recent run as its sample: its values may be an outlier's.
        assert!(SampleFrom::Digest.sentence().contains("slowest recent run"));
        assert!(SampleFrom::SlowLog.sentence().contains("a slow run"));
        assert!(!SampleFrom::History.sentence().contains("outlier"));
    }

    // What the workload's notes and plans say, word for word: their messages come from locales/en.json.
    #[test]
    fn workload_notes_say_what_was_planned_in_english() {
        assert_eq!(
            SampleFrom::Digest.sentence(),
            "Planned from the sample performance_schema keeps for this statement: its slowest recent run, so the values \
             may be an outlier's rather than a typical run's."
        );
        assert_eq!(
            SampleFrom::History.sentence(),
            "Planned from the latest run in performance_schema's statement history."
        );
        assert_eq!(
            SampleFrom::SlowLog.sentence(),
            "Planned from a run in the slow query log: a slow run, so the values may be an outlier's rather than a \
             typical run's."
        );
        let note = |outcome: PlanOutcome| outcome.note().map(|message| message.render());
        assert_eq!(
            note(PlanOutcome { error: Some("Nothing is listening on db:3306".into()), ..Default::default() })
                .as_deref(),
            Some("Could not open a session to plan statements: Nothing is listening on db:3306")
        );
        assert_eq!(
            note(PlanOutcome { planned: 1, unusable: 1, ..Default::default() }).as_deref(),
            Some("Planned 1 query; 1 had only truncated or server-side prepared text.")
        );
        assert_eq!(
            note(PlanOutcome { planned: 0, empty: 1, ..Default::default() }).as_deref(),
            Some("Planned 0 queries; 1 was sampled for values that matched no rows, so the server showed no plan.")
        );
        assert_eq!(
            note(PlanOutcome { planned: 4, no_text: 1, unusable: 2, empty: 3, failed: 5, not_reads: 6, error: None })
                .as_deref(),
            Some(
                "Planned 4 queries; 1 had no recorded statement text, 2 had only truncated or server-side prepared \
                 text, 3 were sampled for values that matched no rows, so the server showed no plan, 5 could not be \
                 explained."
            )
        );
        assert_eq!(
            note(PlanOutcome { planned: 2, failed: 1, ..Default::default() }).as_deref(),
            Some("Planned 2 queries; 1 could not be explained.")
        );
        assert_eq!(
            digests_full(Some(1_500.0)).unwrap().render(),
            "performance_schema's digest table is full (performance_schema_digests_size), so 1.5 s of statement time \
             across the server went into one catch-all row and isn't in these totals: shares are of the time it could \
             attribute."
        );
        assert_eq!(no_logged_plans().render(), "No logged statement could be planned.");
        let consumers = "Run UPDATE performance_schema.setup_consumers SET ENABLED = 'YES' WHERE NAME IN \
                         ('events_statements_current', 'events_statements_history_long'); to keep the latest \
                         statements (no restart needed; add performance_schema_consumer_events_statements_current = ON \
                         and performance_schema_consumer_events_statements_history_long = ON to the server \
                         configuration to keep them after a restart). Or open a statement in the editor and Explain it \
                         there.";
        assert_eq!(
            no_plans_said(Flavor::Mariadb, false, Some(true)),
            (
                "MariaDB keeps statement digests but not the statements themselves, so there is no text to plan."
                    .into(),
                Some(consumers.into())
            )
        );
        assert_eq!(
            no_plans_said(Flavor::Mysql, false, Some(true)),
            (
                "This MySQL keeps statement digests but no sample statement for each (MySQL 8.0 added one), so there is \
                 no text to plan."
                    .into(),
                Some(consumers.into())
            )
        );
        let none = "None of the recorded statements could be planned: their text was truncated, prepared with \
                    placeholders, or no longer in the statement history.";
        assert_eq!(
            no_plans_said(Flavor::Mariadb, false, Some(false)),
            (
                none.into(),
                Some(
                    "MariaDB's statement history keeps only the latest statements \
                     (performance_schema_events_statements_history_long_size). Logging slow statements to the \
                     mysql.slow_log table gives Culprit lasting samples: SET GLOBAL slow_query_log = ON, GLOBAL \
                     log_output = 'FILE,TABLE';"
                        .into()
                )
            )
        );
        assert_eq!(no_plans_said(Flavor::Mysql, true, Some(true)), (none.into(), None));
    }

    #[test]
    fn samples_that_could_not_be_read_are_told_from_samples_that_are_not_there() {
        use crate::reads::testing::{Read, complete};
        let refused = || Err(culprit_protocol::CollectionStop::TimedOut.error());
        let sample = || {
            let row = vec![("digest", "ab".into()), ("sql_text", "SELECT id FROM orders WHERE id = 7".into())];
            Ok(vec![Rec::from_values(row)])
        };
        let grammar = culprit_mysql_portable::PROFILE.grammar();
        let none = || Ok(vec![]);
        // The three history tables, and then the slow query log while no table had a sample.
        for (slow_log, replies, readable, sampled) in [
            (false, vec![sample(), none(), none()], true, true),
            (false, vec![none(), none(), none()], true, false),
            (false, vec![refused(), sample(), none()], false, true),
            (false, vec![sample(), none(), refused()], false, true),
            (true, vec![sample(), none(), none()], true, true),
            (true, vec![none(), none(), none(), refused()], false, false),
            (true, vec![refused(), none(), none(), none()], false, false),
        ] {
            let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mariadb, true);
            probe.slow_query_log = slow_log;
            probe.log_output = if slow_log { "TABLE" } else { "FILE" }.into();
            let mut kept = [digest("ab", 1.0, 1.0, 1.0)];
            kept[0].stat = recorded("ab");
            kept[0].stat.text = "SELECT `id` FROM `orders` WHERE `id` = ?".into();
            let mut reader = Read::with(replies);
            let read = complete(attach_samples(&mut reader, &probe, &SnapshotOptions::default(), &mut kept, grammar));
            assert!(reader.replies.is_empty(), "every scripted read was asked for");
            assert_eq!(read.is_ok(), readable);
            assert_eq!(kept[0].sample.is_some(), sampled);
        }
    }

    #[test]
    fn the_slow_log_gives_a_statement_only_a_run_of_its_own() {
        use crate::reads::testing::{Read, complete};
        let run = |sql: &str| {
            Rec::from_values(vec![
                ("at", "2026-11-13T08:00:00Z".into()),
                ("epoch", Value::UInt(1_794_556_800)),
                ("ms", "12.345".into()),
                ("lock_ms", Value::Null),
                ("rows_examined", Value::Null),
                ("rows_sent", Value::Null),
                ("sql_text", sql.into()),
            ])
        };
        let sample_of = |text: &str, runs: &[&str]| {
            let mut probe = crate::reads::acquire::probe::fixture(Flavor::Mariadb, true);
            (probe.slow_query_log, probe.log_output) = (true, "TABLE".into());
            let mut kept = [digest("ab", 1.0, 1.0, 1.0)];
            kept[0].stat = recorded("ab");
            kept[0].stat.text = crate::digest_text::that_ran(text).into();
            let logged = runs.iter().map(|sql| run(sql)).collect();
            let mut reader = Read::with(vec![Ok(vec![]), Ok(vec![]), Ok(vec![]), Ok(logged)]);
            let grammar = culprit_mysql_portable::PROFILE.grammar();
            let options = SnapshotOptions::default();
            complete(attach_samples(&mut reader, &probe, &options, &mut kept, grammar)).unwrap();
            kept[0].sample.take()
        };
        let (own, other) = ("SELECT id FROM orders WHERE id = 7", "SELECT name FROM customers WHERE id = 7");
        let sample = |runs: &[&str]| sample_of("SELECT `id` FROM `orders` WHERE `id` = ?", runs);
        assert_eq!(sample(&[other, own]).as_deref(), Some(own));
        // MySQL 9.7 keeps no value of a statement that a client prepared. The slow log has them.
        let prepared = sample_of("EXECUTE SELECT `id` FROM `orders` WHERE `id` = ?", &[other, own]);
        assert_eq!(prepared.as_deref(), Some(own));
        assert_eq!(sample(&[other]), None);
    }

    #[test]
    fn consumers_that_could_not_be_read_leave_the_reason_unknown() {
        use crate::reads::testing::{Read, complete};
        let probe = crate::reads::acquire::probe::fixture(Flavor::Mariadb, true);
        let off = || Ok(vec![Rec::from_values(vec![("name", "events_statements_history_long".into())])]);
        let refused = || Err(culprit_protocol::CollectionStop::TimedOut.error());
        for (reply, sample_text, consumers_off) in [
            (off(), false, Some(true)),
            (Ok(vec![]), false, Some(false)),
            (refused(), false, None),
            (refused(), true, None),
        ] {
            let (why, hint) = complete(no_plans_reason(&mut Read::with(vec![reply]), &probe, sample_text));
            let expected = no_plans_said(Flavor::Mariadb, sample_text, consumers_off);
            assert_eq!((why.render(), hint.map(|hint| hint.render())), expected);
        }
        let unknown = "None of the recorded statements could be planned. Culprit couldn't read whether \
                       performance_schema keeps their text (setup_consumers), so the reason is unknown.";
        assert_eq!(no_plans_said(Flavor::Mariadb, false, None).0, unknown);
        assert!(!no_plans_said(Flavor::Mariadb, true, None).0.contains("setup_consumers"));
    }

    #[test]
    fn plan_notes_tell_missing_text_from_writes() {
        let outcome = PlanOutcome { planned: 2, no_text: 3, not_reads: 4, ..Default::default() };
        assert_eq!(
            outcome.note().map(|note| note.render()).as_deref(),
            Some("Planned 2 queries; 3 had no recorded statement text.")
        );
        assert_eq!(PlanOutcome { planned: 5, not_reads: 2, ..Default::default() }.note(), None);
        assert!(reads_shape(" (SELECT 1)") && !reads_shape("UPDATE t SET a = 1"));
    }

    /// As MySQL 9.7 counts a statement that a client prepared. Each of the three has a digest of its own.
    #[test]
    fn a_statement_that_a_client_prepared_is_the_read_or_the_write_that_it_is() {
        let shown = |text: &str| {
            let row = Rec::from_values(vec![
                ("digest", "ab".into()),
                ("digest_text", text.into()),
                ("calls", Value::UInt(2)),
                ("total_ps", Value::UInt(4_000_000_000)),
                (crate::reads::native::statements::LOCK_TIME_COLUMN, Value::Null),
            ]);
            super::digest(&row, false, &BTreeSet::new()).unwrap().stat.text
        };
        let (read, write) = ("SELECT NAME FROM `orders` WHERE `id` = ?", "UPDATE `orders` SET NAME = ? WHERE `id` = ?");
        for (statement, reads) in [(read, true), (write, false)] {
            assert_eq!(shown(statement), statement);
            assert_eq!(shown(&format!("EXECUTE {statement}")), statement);
            assert_eq!(reads_shape(&shown(&format!("EXECUTE {statement}"))), reads);
            for word in ["PREPARE", "DEALLOCATE"] {
                let only_that = format!("{word} {statement}");
                assert!(shown(&only_that) == only_that && !reads_shape(&only_that), "it read nothing");
            }
        }
        assert_eq!(shown("EXECUTE `s` USING @?"), "EXECUTE `s` USING @?", "somebody typed it");
        assert_eq!(shown("EXECUTE CALL `p` ( )"), "CALL `p` ( )");
    }

    #[test]
    fn cpu_requires_enabled_instrumentation_and_preserves_a_measured_zero() {
        let mut measured = digest("cpu", 2.0, 1.0, 1.0);
        measured.stat.cpu_time_ms = Some(3.0);
        assert_eq!(cpu_total(std::slice::from_ref(&measured), false), None);
        measured.stat.cpu_time_ms = Some(0.0);
        assert_eq!(cpu_total(std::slice::from_ref(&measured), true), Some(0.0));
        assert_eq!(cpu_total(&[measured, digest("unknown", 2.0, 1.0, 1.0)], true), None);
    }

    #[test]
    fn keeps_chatty_and_scan_heavy_digests() {
        let mut all: Vec<Digest> = (0..20).map(|i| digest(&format!("t{i}"), 1000.0 - f64::from(i), 1.0, 1.0)).collect();
        all.push(digest("chatty", 1.0, 1e6, 1.0));
        all.push(digest("scanner", 2.0, 1.0, 1e9));
        let kept = select_top(all, 8);
        let ids: Vec<&str> = kept.iter().map(|d| d.stat.id.as_str()).collect();
        assert_eq!(kept.len(), 8);
        assert!(ids.contains(&"chatty") && ids.contains(&"scanner") && ids.contains(&"t0"));
        assert_eq!(ids[0], "t0", "kept digests are ordered by time");
    }

    /// An application that prepares its statement for each run. MySQL 9.7 counts three digests with as many calls.
    #[test]
    fn preparing_and_forgetting_a_statement_are_no_runs_and_take_no_place_of_one() {
        let of = |id: &str, text: &str, time: f64, calls: f64| {
            let mut digest = digest(id, time, calls, 1.0);
            digest.stat.text = text.into();
            digest
        };
        let all = |time: f64| {
            let mut all: Vec<Digest> = (0..20).map(|i| of(&format!("t{i}"), "SELECT ?", 1_000.0, 1.0)).collect();
            all.push(of("prepared", "PREPARE SELECT `id` FROM `orders`", time, 1e6));
            all.push(of("forgotten", "DEALLOCATE SELECT `id` FROM `orders`", 1.0, 1e6));
            all.push(of("chatty", "SELECT `id` FROM `orders`", 2.0, 1e5));
            all
        };
        let kept = |time: f64| select_top(all(time), 8).into_iter().map(|digest| digest.stat.id).collect::<Vec<_>>();
        assert!(kept(3.0).contains(&"chatty".into()), "it ran most often");
        assert!(!kept(3.0).iter().any(|id| id == "prepared" || id == "forgotten"));
        assert_eq!(kept(5_000.0)[0], "prepared", "its time is real");
        assert_eq!(all(3.0).iter().map(Digest::runs).sum::<f64>(), 20.0 + 1e5);
    }

    #[test]
    fn sample_plans_keep_no_literal_values() {
        let json = r#"{"query_block":{"select_id":1,"cost_info":{"query_cost":"1.20"},"table":{"table_name":"customers","access_type":"ALL","rows_examined_per_scan":100,"rows_produced_per_join":10,"filtered":"10.00","cost_info":{"read_cost":"1.00","eval_cost":"0.20","prefix_cost":"1.20","data_read_per_join":"1K"},"used_columns":["id","email"],"attached_condition":"((`shop`.`customers`.`email` = 'alice@example.com') and (`shop`.`customers`.`note` like '%vip%'))"}}}"#;
        let sample = "SELECT id FROM customers WHERE email = 'alice@example.com' AND note LIKE '%vip%'";
        let plan = sample_plan(
            json,
            sample,
            "shop",
            "SELECT `id` FROM `customers` WHERE `email` = ? AND `note` LIKE ?",
            culprit_mysql_portable::PLAN_POLICY,
        )
        .unwrap();
        let text = serde_json::to_string(&plan).unwrap();
        assert!(!text.contains("alice"), "{text}");
        assert!(!text.contains("vip"), "{text}");
        assert!(text.contains("'%?%'"), "the LIKE pattern keeps its shape: {text}");
        assert_eq!(plan.statement.as_deref(), Some("SELECT `id` FROM `customers` WHERE `email` = ? AND `note` LIKE ?"));
        assert!(!plan.props.contains_key(culprit_plans::insights::LIMIT_ROWS), "no LIMIT, no count");
    }

    #[test]
    fn a_sample_keeps_the_count_its_digests_limit_hides() {
        let json = r#"{"query_block":{"select_id":1,"cost_info":{"query_cost":"50000.20"},"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":500000,"rows_produced_per_join":50000,"filtered":"10.00","cost_info":{"read_cost":"45000.00","eval_cost":"5000.20","prefix_cost":"50000.20","data_read_per_join":"106M"},"used_columns":["id","promo_code"],"attached_condition":"(`shop`.`orders`.`promo_code` = 'SPRING-7')"}}}"#;
        let sample = "SELECT id FROM orders WHERE promo_code = 'SPRING-7' LIMIT 50";
        let digest = "SELECT `id` FROM `orders` WHERE `promo_code` = ? LIMIT ?";
        let plan = sample_plan(json, sample, "shop", digest, culprit_mysql_portable::PLAN_POLICY).unwrap();
        assert_eq!(plan.props.get(culprit_plans::insights::LIMIT_ROWS).map(String::as_str), Some("50"));
        // Redacting the plan again (an export, a share) keeps it: it is a number, not a value from the data.
        let again = crate::reads::acquire::native_plan::redact(&plan).unwrap();
        assert_eq!(again.props.get(culprit_plans::insights::LIMIT_ROWS).map(String::as_str), Some("50"));
        assert!(!serde_json::to_string(&again).unwrap().contains("SPRING"));
        // A LIMIT written inside the sample's literal is the application's data, not the statement's shape: it never
        // reaches the plan, which redaction would otherwise leave alone.
        let note = "SELECT id FROM orders WHERE promo_code = 'LIMIT 4242' LIMIT ?";
        let plan = sample_plan(json, note, "shop", digest, culprit_mysql_portable::PLAN_POLICY).unwrap();
        assert!(!plan.props.contains_key(culprit_plans::insights::LIMIT_ROWS), "{:?}", plan.props);
        assert!(!serde_json::to_string(&plan).unwrap().contains("4242"));
    }

    #[test]
    fn samples_that_matched_nothing_are_explained() {
        let json = r#"{"query_block":{"select_id":1,"message":"no matching row in const table"}}"#;
        let plan = sample_plan(
            json,
            "SELECT * FROM orders WHERE id = 0",
            "shop",
            "SELECT * FROM `orders` WHERE `id` = ?",
            culprit_mysql_portable::PLAN_POLICY,
        )
        .unwrap();
        assert!(plan.root.children.is_empty(), "the parser keeps the empty block; attach_plans skips it");
        let outcome = PlanOutcome { planned: 2, empty: 1, ..Default::default() };
        let note = outcome.note().unwrap().render();
        assert!(note.contains("matched no rows"), "{note}");
    }

    #[test]
    fn samples_that_cannot_be_planned_are_skipped() {
        assert!(plannable("SELECT id FROM orders WHERE id = 7"));
        assert!(plannable("  (SELECT 1) UNION (SELECT 2)"));
        assert!(!plannable("SELECT id FROM orders WHERE id = ?"));
        assert!(!plannable("SELECT a, b, c FROM t WHERE x IN (1, 2, ..."));
        assert!(!plannable("UPDATE orders SET x = 1"));
    }

    #[test]
    fn windows_are_measured_in_hours() {
        assert_eq!(hours_between("2026-10-11T06:00:00Z", "2026-10-11T07:30:00Z"), Some(1.5));
        assert_eq!(crate::activity::wait_category("wait/io/file/innodb/innodb_data_file"), "IO");
        assert_eq!(crate::activity::wait_category("wait/lock/metadata/sql/mdl"), "Lock");
    }
}
