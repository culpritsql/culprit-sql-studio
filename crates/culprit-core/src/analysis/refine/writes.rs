//! Table and write relationships are selected from catalog identity and numeric detector facts.
use super::{
    BTreeMap, BTreeSet, Finding, FindingCause, FindingRole, QueryStat, Refine, Severity, finding_table, format, key,
    leaf, merge, position_on, ran_once, signals, support, t,
};
use crate::RefinementDecision;
use crate::SnapshotDraft as Snapshot;
use culprit_model::finding::{FindingBloat, FindingLogWrite};

#[derive(Clone, Copy)]
pub(super) enum Policy {
    DeadRows,
    ColdUpdates,
    LargeValues,
}
impl Policy {
    fn id(self) -> &'static str {
        match self {
            Self::DeadRows => "dead-rows-explain-bloat",
            Self::ColdUpdates => "cold-updates-explain-log",
            Self::LargeValues => "large-values-explain-log",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::DeadRows => "dead rows are the table's empty space",
            Self::ColdUpdates => "updates that aren't HOT explain their WAL",
            Self::LargeValues => "large values explain the log their writes make",
        }
    }
}
pub(super) struct Rule(pub Policy);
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
fn written_table(
    s: &Snapshot,
    q: &QueryStat,
    grammar: &crate::dialect::GrammarProfile,
    plans: Option<crate::CheckPlans<'_>>,
) -> Option<(&'static str, String)> {
    let (_, verb) = support::first_verb(support::main_statement(&q.text))?;
    if !matches!(verb, "insert" | "update" | "merge") {
        return None;
    }
    let plan = support::check_query_plan(q, plans).map(|p| p.wire());
    let targets = support::write_targets_with(q, plan, || grammar);
    let tables: Vec<_> = s
        .tables
        .iter()
        .filter(|t| targets.iter().any(|target| support::names_table(target, &t.schema, &t.name)))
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

fn write_proofs(
    snapshot: &Snapshot,
    findings: &[Finding],
    grammar: &crate::dialect::GrammarProfile,
    plans: Option<crate::CheckPlans<'_>>,
) -> BTreeMap<String, WriteProof> {
    findings
        .iter()
        .filter(|finding| finding.facts.refine_role == Some(FindingRole::LogVolume))
        .filter_map(|finding| {
            let queries = merge::complete_queries(snapshot, finding)?;
            let [query] = queries.as_slice() else { return None };
            let (verb, table) = written_table(snapshot, query, grammar, plans)?;
            Some((query.id.clone(), WriteProof { verb, table }))
        })
        .collect()
}

fn decide(
    policy: Policy,
    workload: Option<&crate::Workload>,
    tables: &[crate::TableStat],
    findings: &[Finding],
    writes: &BTreeMap<String, WriteProof>,
) -> Option<Decision> {
    let queries = |finding: &Finding| {
        let workload = workload?;
        finding.queries.iter().map(|reference| workload.query(&reference.id)).collect::<Option<Vec<_>>>()
    };
    for (from, f) in findings.iter().enumerate() {
        let table = finding_table(f);
        let (into, evidence) = match policy {
            Policy::DeadRows if f.facts.refine_role == Some(FindingRole::TableBloat) => {
                let Some(bloat) = &f.facts.bloat else { continue };
                if !tables
                    .iter()
                    .find(|t| t.qualified().eq_ignore_ascii_case(&table))
                    .and_then(|table| culprit_check_kit::table_advice::dead_share(table.dead_rows, table.rows))
                    .is_some_and(|dead| dead >= bloat.share * signals::DEAD_EXPLAINS_BLOAT)
                {
                    continue;
                }
                let Some(into) = position_on(findings, FindingCause::DeadRows, &table) else { continue };
                (into, Evidence::Bloat(bloat.clone()))
            }
            Policy::ColdUpdates | Policy::LargeValues if f.facts.refine_role == Some(FindingRole::LogVolume) => {
                let Some(linked) = queries(f) else { continue };
                let [q] = linked.as_slice() else { continue };
                let Some(WriteProof { verb, table }) = writes.get(&q.id) else { continue };
                let Some(log) = f.facts.log_write.clone() else { continue };
                if matches!(policy, Policy::ColdUpdates) {
                    if *verb != "update" {
                        continue;
                    }
                    let Some(t) = tables.iter().find(|t| t.qualified().eq_ignore_ascii_case(table)) else {
                        continue;
                    };
                    let Some(cold) = t
                        .updates
                        .zip(t.storage.as_ref().and_then(|storage| storage.hot_updates))
                        .map(|(updates, hot)| updates - hot)
                    else {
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
                        .filter(|&at| findings[at].facts.large_rows.is_some() && queries(&findings[at]).is_some())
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
impl Refine for Rule {
    fn name(&self) -> &str {
        self.0.label()
    }
    fn refine_traced_in(
        &self,
        s: &Snapshot,
        findings: &mut Vec<Finding>,
        engine: crate::EngineAccess,
        engines: crate::CheckEngines<'_>,
    ) -> Vec<RefinementDecision> {
        self.apply(s, findings, engine, Some(engines.plans()))
    }
}

impl Rule {
    fn apply(
        &self,
        s: &Snapshot,
        findings: &mut Vec<Finding>,
        access: crate::EngineAccess,
        plans: Option<crate::CheckPlans<'_>>,
    ) -> Vec<RefinementDecision> {
        let profile = access.profile();
        let grammar = profile.grammar();
        let mut trace = Vec::new();
        let mut joined = BTreeSet::new();
        let writes = if matches!(self.0, Policy::DeadRows) {
            BTreeMap::new()
        } else {
            write_proofs(s, findings, grammar, plans)
        };
        while let Some(d) = decide(self.0, s.workload.as_ref(), &s.tables, findings, &writes) {
            trace.push(merge::trace(self.0.id(), findings, d.from, d.into));
            let a = merge::Absorption::decide(s, findings, d.into, d.from);
            a.apply_state(findings);
            if let Evidence::Cold { once: true, .. } = d.evidence {
                findings[d.into].severity = Severity::Low;
            }
            let target = &mut findings[d.into];
            let mut note = None;
            match d.evidence {
                Evidence::Bloat(bloat) => target.caveats.push(t!(
                    "refine.writes.bloat_caveat",
                    bytes = format::bytes(bloat.bytes),
                    table = leaf(&finding_table(&a.source)),
                    share = format::percent(bloat.share)
                )),
                Evidence::Cold { query, rows, log, once } => {
                    if let Some((w, q)) = s.workload.as_ref().and_then(|w| Some((w, w.query(&query)?))) {
                        let (handle, rows, bytes) = (
                            support::query_handle_of(q).leading_words(),
                            format::count(rows),
                            format::bytes(log.bytes),
                        );
                        target.summary.push(' ');
                        target.summary.push_str(&match log.per_row {
                            Some(per_row) => t!(
                                "refine.writes.cold_per_row",
                                handle = handle,
                                rows = rows,
                                bytes = &bytes,
                                per_row = format::bytes(per_row)
                            ),
                            None => t!("refine.writes.cold", handle = handle, rows = rows, bytes = &bytes),
                        });
                        target.metrics.push(crate::Metric::said(
                            crate::key!("refine.writes.metric.wal_its_update_wrote"),
                            log.bytes,
                            crate::Unit::Bytes,
                        ));
                        if once {
                            target.caveats.insert(0, t!("refine.writes.cold_once", window = w.window_phrase()));
                        }
                        note = Some(t!("refine.writes.cold_note", bytes = bytes));
                    }
                }
                Evidence::Large => {
                    joined.insert(target.id.clone());
                }
            }
            a.render(findings, note);
            a.finish(findings);
        }
        for f in findings.iter_mut().filter(|f| joined.contains(&f.id)) {
            let listed = merge::complete_queries(s, f).expect("complete merged query evidence");
            f.summary = signals::restate_large_rows_in(s, f, &listed, profile).expect("retained table evidence");
            let table = finding_table(f);
            let writers: Vec<_> = listed
                .iter()
                .filter_map(|q| {
                    let (verb, written) = written_table(s, q, grammar, plans)?;
                    let bytes = q.costs.as_ref()?.log_bytes.filter(|b| *b > 0.0)?;
                    (written == table).then_some((*q, verb, bytes))
                })
                .collect();
            if let Some(said) = log_of_writers(profile, &writers) {
                f.summary.push(' ');
                f.summary.push_str(&said);
            }
            let total = writers.iter().map(|(_, _, bytes)| bytes).sum();
            let metric = key!("refine.writes.metric.log_written_by_its_writes");
            match f.metrics.iter_mut().find(|m| m.is(metric)) {
                Some(m) => m.value = total,
                None => f.metrics.push(crate::Metric::said(metric, total, crate::Unit::Bytes)),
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
}

/// What the engine calls its log, as a sentence names it: "WAL", "transaction log".
fn log_name(profile: &crate::Profile) -> String {
    let log = profile.statement_metrics().log;
    t!("refine.writes.log_name", log = crate::wire_name(&log))
}

/// Log a statement wrote for each row it changed, when it counted them.
fn per_row(q: &QueryStat, bytes: f64) -> Option<f64> {
    q.rows.filter(|r| *r > 0.0).map(|rows| bytes / rows)
}

/// The log the writes of a large-rows table made, said once for all of them: one writer by its handle, several by what
/// they are ("77.2 MB by an insert (about 412 KB a row) and 15.3 MB by 2 updates (about 90.8 KB a row)").
fn log_of_writers(profile: &crate::Profile, writers: &[(&QueryStat, &'static str, f64)]) -> Option<String> {
    let log = log_name(profile);
    let a_row = |bytes: f64, rows: Option<f64>| rows.filter(|r| *r > 0.0).map(|r| format::bytes(bytes / r));
    if let [(q, _, bytes)] = writers {
        let (handle, bytes, per_row) =
            (support::query_handle_of(q).leading_words(), format::bytes(*bytes), a_row(*bytes, q.rows));
        return Some(match per_row {
            Some(per_row) => {
                t!("refine.writes.one_writer_per_row", handle = handle, bytes = bytes, log = log, per_row = per_row)
            }
            None => t!("refine.writes.one_writer", handle = handle, bytes = bytes, log = log),
        });
    }
    // By kind of write, the kind that logged most first; a row count only where every one of them counted its rows.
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
        // Several writes of one kind (one alone is said by its handle above).
        [(verb, n, bytes, rows)] => {
            let per_row = a_row(*bytes, *rows);
            let (count, bytes) = (n.to_string(), format::bytes(*bytes));
            match per_row {
                Some(per_row) => t!(
                    "refine.writes.one_kind_per_row",
                    n = *n,
                    count = count,
                    verb = *verb,
                    bytes = bytes,
                    log = log,
                    per_row = per_row
                ),
                None => t!("refine.writes.one_kind", n = *n, count = count, verb = *verb, bytes = bytes, log = log),
            }
        }
        _ => {
            let parts: Vec<String> = kinds
                .iter()
                .map(|(verb, n, bytes, rows)| {
                    let writes = t!("refine.writes.writes", verb = *verb, n = *n, count = n.to_string());
                    match a_row(*bytes, *rows) {
                        Some(per_row) => {
                            t!(
                                "refine.writes.logged_by_per_row",
                                bytes = format::bytes(*bytes),
                                writes = writes,
                                per_row = per_row
                            )
                        }
                        None => t!("refine.writes.logged_by", bytes = format::bytes(*bytes), writes = writes),
                    }
                })
                .collect();
            t!(
                "refine.writes.kinds",
                n = writers.len(),
                count = writers.len().to_string(),
                total = format::bytes(total),
                log = log,
                parts = format::list(&parts)
            )
        }
    })
}
