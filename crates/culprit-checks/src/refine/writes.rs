//! Table and write relationships are selected from catalog identity and numeric detector facts.

use std::collections::HashMap;

use culprit_check_kit::evidence::ran_once;
use culprit_check_kit::table_advice::dead_share;
use culprit_model::finding::{FindingBloat, FindingCause, FindingLogWrite, FindingRole};
use culprit_model::i18n::{MessageValue, recipe};
use culprit_model::refinement::RefinementDecision;
use culprit_model::workload::QueryStat;
use culprit_model::{Metric, Profile, Severity, Unit, key, message, t, wire_name};

use crate::large_rows::{TableContext, restate as restate_large_rows};

use super::{
    PortableFacts, RefinableFinding, RefineContext, RefinePlan, RefineTable, WriteTarget, admitted_query_plan, merge,
    table_subject,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    DeadRows,
    ColdUpdates,
    LargeValues,
}

impl Policy {
    pub fn id(self) -> &'static str {
        match self {
            Self::DeadRows => "dead-rows-explain-bloat",
            Self::ColdUpdates => "cold-updates-explain-log",
            Self::LargeValues => "large-values-explain-log",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DeadRows => "dead rows are the table's empty space",
            Self::ColdUpdates => "updates that aren't HOT explain their WAL",
            Self::LargeValues => "large values explain the log their writes make",
        }
    }
}

enum Evidence {
    Bloat { bloat: FindingBloat, table: usize },
    Cold { query: String, rows: f64, log: FindingLogWrite, once: bool },
    Large { table: usize },
}

struct Decision {
    from: usize,
    into: usize,
    evidence: Evidence,
}

/// A modifying plan or parsed SQL resolves to exactly one catalog table. An unqualified name shared by schemas is
/// insufficient evidence; a formatted query handle is never an identity.
fn written_table<F, P: RefinePlan, C, V, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    q: &QueryStat<P, C, V, W>,
) -> Option<WriteTarget> {
    let target = cx
        .catalog()
        .write_target(q, admitted_query_plan(q, cx.plans), &cx.snapshot.server.database, cx.profile.grammar())
        .ok()??;
    matches!(target.verb, "insert" | "update" | "merge").then_some(target)
}

fn write_proofs<'a, F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    cx: &RefineContext<'a, F, P, C, V, W, Tb>,
    findings: &[F],
) -> HashMap<&'a str, WriteTarget> {
    findings
        .iter()
        .filter(|finding| finding.facts().refine_role == Some(FindingRole::LogVolume))
        .filter_map(|finding| {
            let queries = cx.snapshot.complete_queries(finding)?;
            let [query] = queries.as_slice() else { return None };
            Some((query.id.as_str(), written_table(cx, query)?))
        })
        .collect()
}

fn position_on(findings: &[impl RefinableFinding], cause: FindingCause, table: &impl RefineTable) -> Option<usize> {
    let identity = table.identity();
    let mut positions = findings.iter().enumerate().filter_map(|(i, finding)| {
        (finding.facts().cause == Some(cause) && table_subject(finding) == Some(identity)).then_some(i)
    });
    let position = positions.next()?;
    positions.next().is_none().then_some(position)
}

fn decide<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &[F],
    writes: &HashMap<&str, WriteTarget>,
) -> Option<Decision> {
    let tables = cx.snapshot.tables;
    for (from, f_entry) in findings.iter().enumerate() {
        let f_facts = f_entry.facts();
        let (into, evidence) = match policy {
            Policy::DeadRows if f_facts.refine_role == Some(FindingRole::TableBloat) => {
                let Some(threshold) = cx.host.dead_explains_bloat else { continue };
                let Some(bloat) = &f_facts.bloat else { continue };
                let Some(table) = cx.observed_table(f_entry) else { continue };
                let observed = tables[table].table_stat();
                if !dead_share(observed.dead_rows, observed.rows).is_some_and(|dead| dead >= bloat.share * threshold) {
                    continue;
                }
                let Some(into) = position_on(findings, FindingCause::DeadRows, &tables[table]) else { continue };
                (into, Evidence::Bloat { bloat: bloat.clone(), table })
            }
            Policy::ColdUpdates | Policy::LargeValues if f_facts.refine_role == Some(FindingRole::LogVolume) => {
                let Some(linked) = cx.snapshot.complete_queries(f_entry) else { continue };
                let [q] = linked.as_slice() else { continue };
                let Some(&WriteTarget { verb, table }) = writes.get(q.id.as_str()) else { continue };
                let observed = &tables[table];
                let Some(log) = f_facts.log_write.clone() else { continue };
                if matches!(policy, Policy::ColdUpdates) {
                    if verb != "update" {
                        continue;
                    }
                    let Some((updates, hot)) = observed.table_stat().updates.zip(observed.hot_updates()) else {
                        continue;
                    };
                    let cold = updates - hot;
                    let Some(rows) = q.rows.filter(|rows| cold > 0.0 && *rows >= 0.5 * cold) else { continue };
                    let Some(into) = position_on(findings, FindingCause::HotUpdates, observed) else { continue };
                    (into, Evidence::Cold { query: q.id.clone(), rows, log, once: ran_once(q) })
                } else {
                    if !log.per_row.is_some_and(|bytes| bytes >= 8192.0) {
                        continue;
                    }
                    let Some(into) = position_on(findings, FindingCause::LargeRows, observed).filter(|&at| {
                        findings[at].facts().large_rows.is_some()
                            && cx.snapshot.complete_queries(&findings[at]).is_some()
                    }) else {
                        continue;
                    };
                    (into, Evidence::Large { table })
                }
            }
            _ => continue,
        };
        return Some(Decision { from, into, evidence });
    }
    None
}

pub fn apply<
    F: RefinableFinding,
    P: RefinePlan,
    C: AsRef<culprit_model::workload::QueryCosts>,
    V,
    W,
    Tb: RefineTable,
>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut Vec<F>,
) -> Vec<RefinementDecision> {
    let s = &cx.snapshot;
    let profile = cx.profile;
    let mut trace = Vec::new();
    let mut joined = HashMap::new();
    let writes = if matches!(policy, Policy::DeadRows) { HashMap::new() } else { write_proofs(cx, findings) };
    while let Some(d) = decide(policy, cx, findings, &writes) {
        trace.push(merge::trace(policy.id(), findings, d.from, d.into));
        let a = merge::Absorption::decide(s, findings, d.into, d.from);
        a.apply_state(findings);
        if let Evidence::Cold { once: true, .. } = d.evidence {
            findings[d.into].finding_mut().severity = Severity::Low;
        }
        let mut note = None;
        match d.evidence {
            Evidence::Bloat { bloat, table } => {
                let target = findings[d.into].finding_mut();
                let caveat = target.facts.portable_mut().messages.say(message!(
                    "refine.writes.bloat_caveat",
                    engine = profile.label(),
                    bytes = MessageValue::Bytes(bloat.bytes),
                    table = &s.tables[table].table_stat().name,
                    share = MessageValue::Percent(bloat.share)
                ));
                target.caveats.push(caveat);
            }
            Evidence::Cold { query, rows, log, once } => {
                if let Some((w, q)) = s.statements.workload.zip(s.statements.query(&query)) {
                    let handle = recipe(|| cx.query_handle_of(q).leading_words());
                    let sentence = match log.per_row {
                        Some(per_row) => culprit_model::message!(
                            "refine.writes.cold_per_row",
                            handle = handle,
                            rows = MessageValue::Count(rows),
                            bytes = MessageValue::Bytes(log.bytes),
                            per_row = MessageValue::Bytes(per_row)
                        ),
                        None => culprit_model::message!(
                            "refine.writes.cold",
                            handle = handle,
                            rows = MessageValue::Count(rows),
                            bytes = MessageValue::Bytes(log.bytes)
                        ),
                    };
                    super::append_summary_message(&mut findings[d.into], sentence);
                    let target = findings[d.into].finding_mut();
                    let written = key!("refine.writes.metric.wal_its_update_wrote");
                    super::add_metric(target, || Metric::said(written, log.bytes, Unit::Bytes));
                    if once {
                        let caveat = recipe(|| t!("refine.writes.cold_once", window = w.window_phrase()));
                        super::prepend_caveat(target, caveat);
                    }
                    note = Some(message!("refine.writes.cold_note", bytes = MessageValue::Bytes(log.bytes)));
                }
            }
            Evidence::Large { table } => {
                joined.insert(table, findings[d.into].finding().id.clone());
            }
        }
        a.render(findings, note);
        a.finish(findings);
    }
    if joined.is_empty() {
        return trace;
    }
    let table_context = TableContext {
        profile,
        server: s.server,
        columns: s.columns,
        earlier: s.sizes_before,
        taken_at: s.taken_at,
        workload: s.statements.workload,
    };
    for f_entry in findings.iter_mut().filter(|f| f.facts().cause == Some(FindingCause::LargeRows)) {
        let Some(table) = cx.observed_table(f_entry) else { continue };
        if joined.get(&table) != Some(&f_entry.finding().id) {
            continue;
        }
        let listed = s.complete_queries(f_entry).expect("complete merged query evidence");
        let facts = f_entry.facts().large_rows.clone().expect("retained large rows facts");
        let restated = recipe(|| restate_large_rows(&table_context, &s.tables[table], facts.clone(), listed.clone()));
        super::replace_summary(f_entry, restated);
        let writers: Vec<_> = listed
            .iter()
            .filter_map(|q| {
                let written = written_table(cx, q)?;
                let bytes = q.costs.as_ref()?.as_ref().log_bytes.filter(|b| *b > 0.0)?;
                (written.table == table).then_some((*q, written.verb, bytes))
            })
            .collect();
        if let Some(said) = log_of_writers_message(cx, &writers) {
            super::append_summary_message(f_entry, said);
        }
        let f = f_entry.finding_mut();
        let total = writers.iter().map(|(_, _, bytes)| bytes).sum();
        let metric = key!("refine.writes.metric.log_written_by_its_writes");
        match f.metrics.iter_mut().find(|m| m.is(metric)) {
            Some(m) => m.value = total,
            None => super::add_metric(f, || Metric::said(metric, total, Unit::Bytes)),
        }
        for (q, _, bytes) in &writers {
            if let Some(r) = f.queries.iter_mut().find(|r| r.id == q.id && r.note.is_none()) {
                let log = log_name_message(profile);
                r.note = Some(f.facts.portable_mut().messages.say(match per_row(q, *bytes) {
                    Some(b) => message!("refine.writes.note_per_row", bytes = MessageValue::Bytes(b), log = log),
                    None => message!("refine.writes.note", bytes = MessageValue::Bytes(*bytes), log = log),
                }));
            }
        }
    }
    trace
}

/// What the engine calls its log, as a sentence names it.
fn log_name_message(profile: &Profile) -> culprit_model::i18n::Message {
    let log = profile.statement_metrics().log;
    culprit_model::message!("refine.writes.log_name", log = wire_name(&log))
}

/// Log a statement wrote for each row it changed, when it counted them.
fn per_row<P, C, V, W>(q: &QueryStat<P, C, V, W>, bytes: f64) -> Option<f64> {
    q.rows.filter(|r| *r > 0.0).map(|rows| bytes / rows)
}

/// The log the writes of a large-rows table made, said once for all of them.
type LogWriters<'a, Query> = [(&'a Query, &'static str, f64)];

fn log_of_writers_message<F, P: RefinePlan, C, V, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    writers: &LogWriters<'_, QueryStat<P, C, V, W>>,
) -> Option<culprit_model::i18n::Message> {
    use culprit_model::i18n::{Message, MessageValue};
    let log = log_name_message(cx.profile);
    let a_row = |bytes: f64, rows: Option<f64>| rows.filter(|r| *r > 0.0).map(|r| MessageValue::Bytes(bytes / r));
    if let [(q, _, bytes)] = writers {
        let (handle, bytes_val, per_row) =
            (cx.query_handle_of(q).leading_words(), MessageValue::Bytes(*bytes), a_row(*bytes, q.rows));
        return Some(match per_row {
            Some(per_row) => culprit_model::message!(
                "refine.writes.one_writer_per_row",
                handle = handle,
                bytes = bytes_val,
                log = log,
                per_row = per_row
            ),
            None => culprit_model::message!("refine.writes.one_writer", handle = handle, bytes = bytes_val, log = log),
        });
    }
    let mut kinds: Vec<(&'static str, usize, f64, Option<f64>)> = Vec::new();
    for (q, verb, bytes) in writers {
        match kinds.iter_mut().find(|(v, ..)| v == verb) {
            Some((_, n, b, rows)) => {
                *n += 1;
                *b += bytes;
                *rows = rows.zip(q.rows).map(|(a, r)| a + r);
            }
            None => kinds.push((verb, 1, *bytes, q.rows)),
        }
    }
    kinds.sort_by(|a, b| b.2.total_cmp(&a.2));
    let total: f64 = kinds.iter().map(|(_, _, b, _)| b).sum();
    Some(match kinds.as_slice() {
        [] => return None,
        [(verb, n, bytes, rows)] => {
            let per_row = a_row(*bytes, *rows);
            let (count, bytes) = (MessageValue::Digits(n.to_string()), MessageValue::Bytes(*bytes));
            match per_row {
                Some(per_row) => culprit_model::message!(
                    "refine.writes.one_kind_per_row",
                    n = *n,
                    count = count,
                    verb = *verb,
                    bytes = bytes,
                    log = log,
                    per_row = per_row
                ),
                None => culprit_model::message!(
                    "refine.writes.one_kind",
                    n = *n,
                    count = count,
                    verb = *verb,
                    bytes = bytes,
                    log = log
                ),
            }
        }
        _ => {
            let parts: Vec<Message> = kinds
                .iter()
                .map(|(verb, n, bytes, rows)| {
                    let writes = culprit_model::message!(
                        "refine.writes.writes",
                        verb = *verb,
                        n = *n,
                        count = MessageValue::Digits(n.to_string())
                    );
                    match a_row(*bytes, *rows) {
                        Some(per_row) => culprit_model::message!(
                            "refine.writes.logged_by_per_row",
                            bytes = MessageValue::Bytes(*bytes),
                            writes = writes,
                            per_row = per_row
                        ),
                        None => culprit_model::message!(
                            "refine.writes.logged_by",
                            bytes = MessageValue::Bytes(*bytes),
                            writes = writes
                        ),
                    }
                })
                .collect();
            culprit_model::message!(
                "refine.writes.kinds",
                n = writers.len(),
                count = MessageValue::Digits(writers.len().to_string()),
                total = MessageValue::Bytes(total),
                log = log,
                parts = Message::list(parts)
            )
        }
    })
}

#[cfg(test)]
mod tests;
