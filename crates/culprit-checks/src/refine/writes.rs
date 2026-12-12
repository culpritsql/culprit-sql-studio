//! Table and write relationships are selected from catalog identity and numeric detector facts.

use std::collections::{BTreeMap, BTreeSet};

use culprit_check_kit::statement_handle::first_verb;
use culprit_check_kit::table_advice::dead_share;
use culprit_model::catalog::TableStat;
use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{FindingBloat, FindingCause, FindingLogWrite, FindingRole};
use culprit_model::refinement::RefinementDecision;
use culprit_model::sql::main_statement;
use culprit_model::workload::QueryStat;
use culprit_model::{CheckPlans, Metric, Profile, Severity, Unit, format, key, t, wire_name};

use crate::large_rows::{StatementUse, TableContext, restate as restate_large_rows};

use super::{
    MAX_REFINE_SQL_BYTES, RefinableFinding, RefineContext, RefinePlan, RefineQueryCosts, RefineSnapshot, RefineTable,
    admitted_query_plan, finding_table, leaf, merge, names_table_for_grammar, position_on, ran_once,
    write_targets_portable,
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
    Bloat(FindingBloat),
    Cold { query: String, rows: f64, log: FindingLogWrite, once: bool },
    Large,
}

struct Decision {
    from: usize,
    into: usize,
    evidence: Evidence,
}

/// A modifying plan or parsed SQL resolves to exactly one catalog table. An unqualified name shared by schemas is
/// insufficient evidence; a formatted query handle is never an identity.
fn written_table<P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    s: &RefineSnapshot<'_, P, C, V, W, T, Tb>,
    q: &QueryStat<P, C, V, W, T>,
    grammar: &GrammarProfile,
    plans: Option<CheckPlans<'_>>,
) -> Option<(&'static str, String)> {
    if q.text.len() > MAX_REFINE_SQL_BYTES {
        return None;
    }
    let (_, verb) = first_verb(main_statement(&q.text))?;
    if !matches!(verb, "insert" | "update" | "merge") {
        return None;
    }
    let plan = admitted_query_plan(q, plans);
    let targets = write_targets_portable(q, plan, || grammar);
    let tables: Vec<_> = s
        .tables
        .iter()
        .filter(|t| targets.iter().any(|target| names_table_for_grammar(target, t.schema(), t.name(), grammar)))
        .collect();
    match tables.as_slice() {
        [t] => Some((verb, t.qualified().to_ascii_lowercase())),
        _ => None,
    }
}

/// Native plans and SQL identify a query's one write target. The lower join sees only this proof.
struct WriteProof {
    verb: &'static str,
    table: String,
}

fn write_proofs<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    snapshot: &RefineSnapshot<'_, P, C, V, W, T, Tb>,
    findings: &[F],
    grammar: &GrammarProfile,
    plans: Option<CheckPlans<'_>>,
) -> BTreeMap<String, WriteProof> {
    findings
        .iter()
        .filter(|finding| finding.facts().refine_role == Some(FindingRole::LogVolume))
        .filter_map(|finding| {
            let queries = merge::complete_queries(snapshot, finding)?;
            let [query] = queries.as_slice() else { return None };
            let (verb, table) = written_table(snapshot, query, grammar, plans)?;
            Some((query.id.clone(), WriteProof { verb, table }))
        })
        .collect()
}

fn decide<F: RefinableFinding, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &[F],
    writes: &BTreeMap<String, WriteProof>,
) -> Option<Decision> {
    let workload = cx.snapshot.workload;
    let tables = cx.snapshot.tables;
    let queries = |finding: &F| {
        let workload = workload?;
        finding.finding().queries.iter().map(|reference| workload.query(&reference.id)).collect::<Option<Vec<_>>>()
    };
    for (from, f_entry) in findings.iter().enumerate() {
        let f_facts = f_entry.facts();
        let table = finding_table(f_entry);
        let (into, evidence) = match policy {
            Policy::DeadRows if f_facts.refine_role == Some(FindingRole::TableBloat) => {
                let Some(bloat) = &f_facts.bloat else { continue };
                if !tables
                    .iter()
                    .find(|t| t.qualified().eq_ignore_ascii_case(&table))
                    .and_then(|table| dead_share(table.dead_rows(), table.rows()))
                    .is_some_and(|dead| dead >= bloat.share * cx.host.dead_explains_bloat)
                {
                    continue;
                }
                let Some(into) = position_on(findings, FindingCause::DeadRows, &table) else { continue };
                (into, Evidence::Bloat(bloat.clone()))
            }
            Policy::ColdUpdates | Policy::LargeValues if f_facts.refine_role == Some(FindingRole::LogVolume) => {
                let Some(linked) = queries(f_entry) else { continue };
                let [q] = linked.as_slice() else { continue };
                let Some(WriteProof { verb, table }) = writes.get(&q.id) else { continue };
                let Some(log) = f_facts.log_write.clone() else { continue };
                if matches!(policy, Policy::ColdUpdates) {
                    if *verb != "update" {
                        continue;
                    }
                    let Some(&cold) = cx.inputs.cold_updates.get(table) else {
                        continue;
                    };
                    let Some(rows) = q.rows.filter(|rows| cold > 0.0 && *rows >= 0.5 * cold) else { continue };
                    let Some(into) = position_on(findings, FindingCause::HotUpdates, table) else { continue };
                    (into, Evidence::Cold { query: q.id.clone(), rows, log, once: ran_once(q) })
                } else {
                    if !log.per_row.is_some_and(|bytes| bytes >= 8192.0) {
                        continue;
                    }
                    let Some(into) = position_on(findings, FindingCause::LargeRows, table)
                        .filter(|&at| findings[at].facts().large_rows.is_some() && queries(&findings[at]).is_some())
                    else {
                        continue;
                    };
                    (into, Evidence::Large)
                }
            }
            _ => continue,
        };
        return Some(Decision { from, into, evidence });
    }
    None
}

fn writes_rows(text: &str) -> bool {
    text.len() <= MAX_REFINE_SQL_BYTES && first_verb(text).is_some_and(|(_, word)| word != "select")
}

pub fn apply<F: RefinableFinding, P: RefinePlan, C: RefineQueryCosts, V, W, T, Tb: RefineTable>(
    policy: Policy,
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    findings: &mut Vec<F>,
) -> Vec<RefinementDecision> {
    let s = &cx.snapshot;
    let profile = cx.profile;
    let grammar = profile.grammar();
    let mut trace = Vec::new();
    let mut joined = BTreeSet::new();
    let writes =
        if matches!(policy, Policy::DeadRows) { BTreeMap::new() } else { write_proofs(s, findings, grammar, cx.plans) };
    while let Some(d) = decide(policy, cx, findings, &writes) {
        trace.push(merge::trace(policy.id(), findings, d.from, d.into));
        let a = merge::Absorption::decide(s, findings, d.into, d.from);
        a.apply_state(findings);
        if let Evidence::Cold { once: true, .. } = d.evidence {
            findings[d.into].finding_mut().severity = Severity::Low;
        }
        let mut note = None;
        match d.evidence {
            Evidence::Bloat(bloat) => findings[d.into].finding_mut().caveats.push(t!(
                "refine.writes.bloat_caveat",
                bytes = format::bytes(bloat.bytes),
                table = leaf(&finding_table(&a.source)),
                share = format::percent(bloat.share)
            )),
            Evidence::Cold { query, rows, log, once } => {
                if let Some((w, q)) = s.workload.and_then(|w| Some((w, w.query(&query)?))) {
                    use culprit_model::i18n::MessageValue;
                    let handle = cx.query_handle_of(q).leading_words();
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
                    target.metrics.push(Metric::said(
                        key!("refine.writes.metric.wal_its_update_wrote"),
                        log.bytes,
                        Unit::Bytes,
                    ));
                    if once {
                        target.caveats.insert(0, t!("refine.writes.cold_once", window = w.window_phrase()));
                    }
                    note = Some(t!("refine.writes.cold_note", bytes = format::bytes(log.bytes)));
                }
            }
            Evidence::Large => {
                joined.insert(findings[d.into].finding().id.clone());
            }
        }
        a.render(findings, note);
        a.finish(findings);
    }
    let table_context = TableContext {
        profile,
        server: s.server,
        columns: s.columns,
        earlier: s.sizes_before,
        taken_at: s.taken_at,
        workload: s.workload,
    };
    for f_entry in findings.iter_mut().filter(|f| joined.contains(&f.finding().id)) {
        let listed = merge::complete_queries(s, f_entry).expect("complete merged query evidence");
        let table_key = finding_table(f_entry);
        let restated = {
            let f = f_entry.finding();
            let facts = f_entry.facts().large_rows.clone().expect("retained large rows facts");
            let found = s
                .tables
                .iter()
                .find(|t| t.qualified().eq_ignore_ascii_case(&f.subject.name))
                .expect("retained table evidence");
            let table = TableStat {
                schema: found.schema().to_owned(),
                name: found.name().to_owned(),
                rows: found.rows(),
                total_bytes: None,
                data_bytes: None,
                index_bytes: None,
                has_primary_key: false,
                is_heap: None,
                seq_scans: None,
                seq_rows_read: None,
                index_scans: None,
                inserts: None,
                updates: None,
                deletes: None,
                dead_rows: found.dead_rows(),
                modifications_since_analyze: None,
                last_vacuum: None,
                last_analyze: None,
                forwarded_records: None,
                xid_age: None,
                forwarded_fetches: None,
                storage: None,
                in_row_bytes: None,
                lob_bytes: None,
                overflow_bytes: None,
                partition_of: None,
                counters_since: None,
                kind: None,
                definition: None,
            };
            let statements = listed.iter().map(|q| StatementUse { query: *q, writes: writes_rows(&q.text) }).collect();
            restate_large_rows(&table_context, &table, facts, statements)
        };
        super::replace_summary_text(f_entry, restated);
        let writers: Vec<_> = listed
            .iter()
            .filter_map(|q| {
                let (verb, written) = written_table(s, q, grammar, cx.plans)?;
                let bytes = q.costs.as_ref()?.log_bytes().filter(|b| *b > 0.0)?;
                (written == table_key).then_some((*q, verb, bytes))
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
            None => f.metrics.push(Metric::said(metric, total, Unit::Bytes)),
        }
        for (q, _, bytes) in &writers {
            if let Some(r) = f.queries.iter_mut().find(|r| r.id == q.id && r.note.is_none()) {
                r.note = Some(match per_row(q, *bytes) {
                    Some(b) => t!("refine.writes.note_per_row", bytes = format::bytes(b), log = log_name(profile)),
                    None => t!("refine.writes.note", bytes = format::bytes(*bytes), log = log_name(profile)),
                });
            }
        }
    }
    trace
}

/// What the engine calls its log, as a sentence names it.
fn log_name(profile: &Profile) -> String {
    log_name_message(profile).render()
}

fn log_name_message(profile: &Profile) -> culprit_model::i18n::Message {
    let log = profile.statement_metrics().log;
    culprit_model::message!("refine.writes.log_name", log = wire_name(&log))
}

/// Log a statement wrote for each row it changed, when it counted them.
fn per_row<P, C, V, W, T>(q: &QueryStat<P, C, V, W, T>, bytes: f64) -> Option<f64> {
    q.rows.filter(|r| *r > 0.0).map(|rows| bytes / rows)
}

/// The log the writes of a large-rows table made, said once for all of them.
type LogWriters<'a, Query> = [(&'a Query, &'static str, f64)];

fn log_of_writers_message<F, P: RefinePlan, C, V, W, T, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, T, Tb>,
    writers: &LogWriters<'_, QueryStat<P, C, V, W, T>>,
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
