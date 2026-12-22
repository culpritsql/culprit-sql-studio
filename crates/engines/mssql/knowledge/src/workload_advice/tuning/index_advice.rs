//! Azure SQL index advice uses the checked catalog and the shared statement measures.

use super::*;
use crate::included_columns::{self, LargeIncludes};
use crate::index_widening::{
    CreateAdvice, ExistingIndex, IndexFilter, IndexKey, IndexTarget, QueryStoreRequest, ReadMemberCoverage,
    RecommendedCreate, WideningDecision, assess_query_store_command, assess_widening,
};
use crate::workload_advice::QueryStorePolicy;
use culprit_model::finding::{AdviceDisposition, IndexAdviceRole};
use culprit_model::plan::MISESTIMATE_FACTOR;
use culprit_model::{ResolvedServer, SqlIdent, format};

/// Azure's score below which it expects an index to save little next to what it costs every write.
const LOW_SCORE: f64 = 10.0;

/// An average run under this is fast: no slow read for an index to speed up (the bar from which a plan does real work,
/// `culprit_plans::insights`' ten milliseconds).
const SLOW_RUN_MS: f64 = 10.0;

/// Statements listed under a recommendation, the heaviest first; the rest are counted.
const LISTED: usize = 5;

/// Azure SQL's recommendation to create an index, weighed against the indexes there and the statements behind it.
pub struct CreateIndex<'s> {
    r: &'s TuningRecommendation,
    ix: &'s RecommendedIndex,
    /// The statements the scan captured that compare every key with a value, the heaviest first.
    filtering: Vec<TableRead<'s>>,
    rows: Option<f64>,
    /// The included columns left out for their large values, and the indexes area's sentence saying so.
    large: Vec<String>,
    large_note: Option<LargeIncludes>,
    create_sql: Option<culprit_model::SuggestedSql>,
    widen: bool,
    /// A heavy statement on exactly these keys, reading for nothing: evidence of its own that the index would pay.
    heavy: Option<HeavyReader<'s>>,
    /// Azure's score, where it says the index is hardly worth having.
    low: Option<f64>,
    advice: Advice<'s>,
    severity: Severity,
}

/// What the recommendation comes to, given the indexes there and the statements the scan measured.
enum Advice<'s> {
    /// Every statement behind it averages under [`SLOW_RUN_MS`] a run (the fastest and slowest averages), and whether
    /// its keys are all bit columns: nothing for it to speed up.
    Fast { fastest: f64, slowest: f64, bits: bool },
    /// An index already finds the rows by the keys; the recommendation would only copy large columns into a second one.
    AlreadyThere(&'s IndexStat),
    /// An index leads with the keys but lacks these included columns: widen it.
    Widen { existing: &'s IndexStat, lacking: Vec<String> },
    /// Azure scores it low, and the heavy statement reads past an index there is: the plan's choice, not this index.
    PickedElsewhere(PickedElsewhere<'s>),
    /// A higher score can still support creation. Keep competing access paths for the caveat.
    Create { leading: Option<Leading<'s>>, picked: Option<PickedElsewhere<'s>> },
}

/// An index on the table that leads with some of the recommended keys.
struct Leading<'s> {
    index: &'s IndexStat,
    keys: Vec<String>,
    /// The heavy statement's plan reads the table through other indexes: (its query id, those indexes).
    instead: Option<(&'s str, Vec<String>)>,
}

pub(super) fn cases<'s>(input: &ScanInput<'s, '_>) -> impl Iterator<Item = TuningFinding<'s>> {
    input.tuning.recommendations.iter().filter(|r| waiting(r)).filter_map(move |recommendation| {
        let (action, index) = recommendation.index_action()?;
        match action {
            IndexAction::Create => {
                if index.columns.is_empty() {
                    return None;
                }
                // The missing-index finding already includes a matching Azure recommendation.
                if input.optimizer.candidates.iter().any(|candidate| {
                    matches_create(
                        index,
                        &candidate.schema,
                        &candidate.table,
                        candidate.equality.iter().chain(&candidate.inequality).map(String::as_str),
                    )
                }) {
                    return None;
                }
                create_index_advice(input, recommendation, index).map(TuningFinding::CreateIndex)
            }
            IndexAction::Drop => drop_index_advice(input, recommendation, index).map(TuningFinding::DropIndex),
        }
    })
}

fn compared_reads<'a>(input: &ScanInput<'a, '_>, index: &RecommendedIndex) -> Vec<TableRead<'a>> {
    if unpartitioned_workload(input.fields).is_none() {
        return Vec::new();
    }
    let mut reads = input.application_reads(&index.schema, &index.table);
    reads.retain(|row| {
        let text = &row.query.text;
        !culprit_model::sql::is_session_statement(text)
            && index.columns.iter().all(|column| {
                crate::index_filter::compares_to_value(input.server.engine().grammar(), text, &index.table, column)
            })
    });
    reads.sort_by(|a, b| b.query.total_time_ms.total_cmp(&a.query.total_time_ms));
    reads
}

fn create_index_advice<'s>(
    input: &ScanInput<'s, '_>,
    r: &'s TuningRecommendation,
    ix: &'s RecommendedIndex,
) -> Option<CreateIndex<'s>> {
    // The statements behind it, where the scan captured them: those that compare every key with a value. One heavy
    // enough, and measured reading pages for nothing, is evidence of its own that the index would pay.
    let filtering = compared_reads(input, ix);
    let table = input.optimizer.catalog.base().table(&ix.schema, &ix.table);
    let rows = table.and_then(|table| table.rows);
    // Large values stay out of INCLUDE, as in the optimizer's requests: copying them into an index costs more than the
    // lookups back to the table it spares.
    let mut include = ix.include.clone();
    let apart = table.and_then(|table| match (table.lob_bytes, table.overflow_bytes) {
        (None, None) => None,
        (lob, overflow) => Some(lob.unwrap_or(0.0) + overflow.unwrap_or(0.0)),
    });
    let large_note = included_columns::assess(&input.fields.columns, &ix.schema, &ix.table, &mut include, apart);
    let large: Vec<String> = ix.include.iter().filter(|c| !include.contains(c)).cloned().collect();
    // An index that leads with the keys may hold the included columns too: then the recommendation predates it (a
    // migration added it since), and it expires on its own; the clustered index holds every column. One that lacks
    // them can be widened instead.
    let same_keys = input.optimizer.catalog.leading_index(&ix.schema, &ix.table, &ix.columns, &ix.columns);
    let lacking: Vec<String> = match same_keys {
        Some(existing) => {
            let held: Vec<&str> =
                existing.key_names().into_iter().chain(existing.include.iter().map(String::as_str)).collect();
            include.iter().filter(|c| !held.iter().any(|h| h.eq_ignore_ascii_case(c))).cloned().collect()
        }
        None => Vec::new(),
    };
    if same_keys.is_some_and(|e| e.is_clustered) || (same_keys.is_some() && lacking.is_empty() && large.is_empty()) {
        return None;
    }
    // Where an index with these keys exists, a statement reading for nothing isn't missing this one.
    let heavy = heavy_reader(input.fields, ix, &filtering).filter(|_| same_keys.is_none());
    // Nor is one whose plan reads the table through another index while one that leads with keys it compares with a
    // value is there: what it reads comes from the plan's choice (the heavy-query finding's to fix), so it is no
    // evidence for creating this one.
    let picked = heavy.as_ref().and_then(|h| picked_elsewhere(input, ix, h));
    let heavy = heavy.filter(|_| picked.is_none());
    // Azure's score weighs what it expects the index to save against its upkeep: a low one is its own word that the
    // index is hardly worth having, unless a heavy statement the scan measured on exactly these keys says otherwise.
    let low = r.score.filter(|s| s.is_finite() && *s < LOW_SCORE);
    // Low on Azure's word alone: the advice is conditional, and so is checking it.
    let conditional = low.is_some() && heavy.is_none();
    // The condition a low score leaves ("if the queries are slow all the same") is one the scan can answer: where every
    // statement behind the recommendation runs fast on average, nothing is slow for the index to speed up.
    let fast = (conditional && same_keys.is_none() && picked.is_none() && !filtering.is_empty())
        .then(|| {
            filtering
                .iter()
                .map(|row| row.query.mean_time_ms)
                .fold((f64::MAX, 0.0f64), |(lo, hi), t| (lo.min(t), hi.max(t)))
        })
        .filter(|(_, slowest)| *slowest < SLOW_RUN_MS);
    let advice = match (same_keys, picked) {
        (None, None) if let Some((fastest, slowest)) = fast => {
            // A key of two values (a bit, a boolean) splits the table in two at most: it narrows little.
            let bits = ix.columns.iter().all(|c| {
                input.fields.columns.iter().any(|col| {
                    col.schema.eq_ignore_ascii_case(&ix.schema)
                        && col.table.eq_ignore_ascii_case(&ix.table)
                        && col.name.eq_ignore_ascii_case(c)
                        && matches!(col.data_type.to_ascii_lowercase().as_str(), "bit" | "boolean" | "bool")
                })
            });
            Advice::Fast { fastest, slowest, bits }
        }
        (Some(existing), _) if lacking.is_empty() => Advice::AlreadyThere(existing),
        (Some(existing), _) => Advice::Widen { existing, lacking },
        // Azure's low score, and the one statement that would say otherwise reads past an index there is: nothing to
        // create, and the heavy-query finding has the fix.
        (None, Some(picked)) if low.is_some() => Advice::PickedElsewhere(picked),
        (None, picked) => Advice::Create {
            picked,
            leading: leading_with_some(&input.fields.indexes, ix).map(|(index, keys)| {
                // The heavy statement's plan says which index it reads the table through: the engine's own choice.
                let instead = heavy.as_ref().and_then(|h| {
                    let used = indexes_read_through(&h.accesses);
                    (!used.is_empty() && !used.iter().any(|u| u.eq_ignore_ascii_case(&index.name)))
                        .then_some((h.query.id.as_str(), used))
                });
                Leading { index, keys, instead }
            }),
        },
    };
    let create_sql =
        input.can_change_index(&ix.schema, &ix.table).then(|| create_sql(input.server, r, ix, &include)).flatten();
    let widen = match &advice {
        Advice::Widen { existing, lacking } if create_sql.is_some() => {
            with_widening(input.server, existing, lacking, |result, _, _| {
                matches!(result, WideningDecision::Applicable(_))
            })
            .unwrap_or(false)
        }
        _ => false,
    };
    Some(CreateIndex {
        r,
        ix,
        filtering,
        rows,
        large,
        large_note,
        create_sql,
        widen,
        heavy,
        low,
        advice,
        severity: if r.score.is_some_and(|s| s.is_finite() && s >= 50.0) { Severity::Medium } else { Severity::Low },
    })
}

/// "nothing" or "less than a row": what a statement's runs return, as a message's `returns`.
fn returns(rows: f64) -> &'static str {
    if rows <= 0.0 { "nothing" } else { "less_than_a_row" }
}

pub(super) fn create_index_words(c: &CreateIndex<'_>, taken_at: &str, server: ResolvedServer<'_>) -> Words {
    let ix = c.ix;
    let columns = format::list(&ix.columns);
    let keys = if ix.columns.len() == 1 {
        columns.clone()
    } else {
        t!("check.tuning_advice.create.all_of", columns = &columns)
    };

    let fix = c.word_fix(server, &columns, &keys);
    Words {
        title: t!("check.tuning_advice.create.title", table = &ix.table, columns = &columns),
        summary: c.word_summary(&columns, &keys, taken_at),
        impact_label: t!("check.tuning_advice.azure_recommended"),
        caveats: c.caveats(&fix),
        fix: Some(fix),
        verify: vec![c.verification()],
        ..Words::default()
    }
}

impl CreateIndex<'_> {
    fn word_summary(&self, columns: &str, keys: &str, taken_at: &str) -> String {
        let Self { r, ix, filtering, .. } = self;
        let table_name = format!("{}.{}", ix.schema, ix.table);
        let behind = match filtering.len() {
            0 => t!("check.tuning_advice.create.summary.behind_none", keys = keys),
            1 => t!(
                "check.tuning_advice.create.summary.behind_one",
                statement = handle(filtering[0].query).words(),
                keys = keys
            ),
            n if n <= LISTED => {
                t!(
                    "check.tuning_advice.create.summary.behind_listed",
                    count = format::digits(n.to_string()),
                    keys = keys
                )
            }
            n => t!(
                "check.tuning_advice.create.summary.behind_heaviest",
                count = format::digits(n.to_string()),
                keys = keys,
                listed = format::digits(LISTED.to_string())
            ),
        };
        [
            t!(
                "check.tuning_advice.create.summary.recommends",
                table = &table_name,
                columns = columns,
                included = if ix.include.is_empty() { "no" } else { "yes" },
                include = format::list(&ix.include),
                dated = if r.valid_since.is_some() { "yes" } else { "no" },
                since = r.valid_since.as_deref().map(|s| format::friendly_date(s, taken_at)).unwrap_or_default(),
                scored = if r.score.is_some() { "yes" } else { "no" },
                score = r.score.map(|s| format!("{s:.0}")).unwrap_or_default()
            ),
            t!("check.tuning_advice.create.summary.weighs", table = &ix.table),
            behind,
        ]
        .join(" ")
    }

    fn conditional(&self) -> bool {
        self.low.is_some() && self.heavy.is_none()
    }

    fn with_rating(&self, summary: String) -> String {
        // Azure's word on its score, said before what to do.
        let rated = match (self.low, &self.heavy) {
            (Some(s), Some(h)) => Some(t!(
                "check.tuning_advice.create.rated_but_heavy",
                score = format::digits(format!("{s:.0}")),
                statement = handle(h.query).words(),
                query = &h.query.id,
                share = format::percent(h.share),
                pages = format::count(h.pages),
                returns = returns(h.rows)
            )),
            (Some(s), None) => {
                Some(t!("check.tuning_advice.create.rated_low", score = format::digits(format!("{s:.0}"))))
            }
            (None, _) => None,
        };
        match rated {
            Some(rating) => format!("{rating} {summary}"),
            None => summary,
        }
    }

    fn creation_fix(&self, reason: Option<String>) -> Fix {
        let action = if self.conditional() {
            t!("check.tuning_advice.create.fix.create_if_slow", table = &self.ix.table)
        } else if self.low.is_some() {
            t!("check.tuning_advice.create.fix.create")
        } else {
            t!("check.tuning_advice.create.fix.create_or_let_azure")
        };
        let summary = self.with_rating(action);
        let summary = match reason {
            Some(reason) => format!("{reason} {summary}"),
            None => summary,
        };
        Fix { summary, sql: self.create_sql.clone(), cost: None }
    }

    fn word_fix(&self, server: ResolvedServer<'_>, columns: &str, keys: &str) -> Fix {
        let Self { ix, filtering, .. } = self;
        let information = |summary| Fix { summary: self.with_rating(summary), sql: None, cost: None };
        match &self.advice {
            Advice::Fast { fastest, slowest, bits } => {
                let average = if format::duration(*fastest) == format::duration(*slowest) {
                    format::duration(*slowest)
                } else {
                    t!(
                        "check.tuning_advice.create.average_range",
                        fastest = format::duration(*fastest),
                        slowest = format::duration(*slowest)
                    )
                };
                information(t!(
                    "check.tuning_advice.create.fix.fast",
                    n = filtering.len(),
                    count = format::digits(filtering.len().to_string()),
                    keys = keys,
                    average = average,
                    bits = match (*bits, ix.columns.len()) {
                        (false, _) => "none",
                        (true, 1) => "one",
                        (true, _) => "many",
                    },
                    columns = columns,
                    copies = if ix.include.is_empty() { "no" } else { "yes" },
                    included = format::digits(ix.include.len().to_string())
                ))
            }
            // The fix says what the existing index has and what the recommendation would add: no caveat repeats it.
            Advice::AlreadyThere(existing) => information(t!(
                "check.tuning_advice.create.fix.already_there",
                index = &existing.name,
                keys = leads(existing, ix),
                large = format::list(&self.large)
            )),
            Advice::Widen { existing, lacking } => {
                with_widening(server, existing, lacking, |result, target, requested| match result {
                    WideningDecision::Applicable(assessment) => {
                        let mut fix = assessment.word();
                        fix.summary = self.with_rating(fix.summary);
                        if self.create_sql.is_none() {
                            fix.sql = None;
                        }
                        fix
                    }
                    WideningDecision::Refused(why) => self.creation_fix(Some(why.word(target, requested))),
                })
                .unwrap_or_else(|_| self.creation_fix(Some(t!("view.plan_advice.index.definitions_unavailable"))))
            }
            Advice::PickedElsewhere(p) => information(t!(
                "check.tuning_advice.create.fix.picked",
                index = &p.other.name,
                keys = format::list(&p.keys),
                query = &p.query.id,
                used = &p.used,
                expected = rows_expected(p.estimate),
                pages = format::count(p.pages),
                returns = returns(p.rows)
            )),
            Advice::Create { .. } => self.creation_fix(None),
        }
    }

    fn caveats(&self, fix: &Fix) -> Vec<String> {
        let ix = self.ix;
        let mut caveats = Vec::new();
        match &self.advice {
            Advice::Widen { existing, lacking } => {
                caveats.push(t!(
                    "check.tuning_advice.create.caveat.lacking",
                    index = &existing.name,
                    keys = leads(existing, ix),
                    lacking = format::list(lacking),
                    n = lacking.len()
                ));
            }
            Advice::Create { leading: Some(leading), picked } => {
                caveats.push(leading.caveat(ix, picked.as_ref()));
            }
            _ => {}
        }
        // Columns left out of INCLUDE matter only for an index worth creating.
        if let Some(note) = self.large_note.as_ref().filter(|_| fix.sql.is_some()) {
            caveats.push(note.note(&ix.schema, &ix.table));
        }
        caveats
    }

    fn verification(&self) -> String {
        match &self.advice {
            Advice::AlreadyThere(_) | Advice::Fast { .. } => {
                t!("check.tuning_advice.create.verify.nothing_to_change")
            }
            Advice::PickedElsewhere(picked) => {
                t!("check.tuning_advice.create.verify.picked", query = &picked.query.id)
            }
            _ if self.conditional() => t!("check.tuning_advice.create.verify.if_applied", table = &self.ix.table),
            _ => match &self.heavy {
                Some(heavy) => t!(
                    "check.tuning_advice.create.verify.fewer_pages",
                    query = &heavy.query.id,
                    pages = format::count(heavy.pages)
                ),
                None => t!("check.tuning_advice.create.verify.fewer_reads", table = &self.ix.table),
            },
        }
    }
}

impl Leading<'_> {
    fn caveat(&self, ix: &RecommendedIndex, picked: Option<&PickedElsewhere<'_>>) -> String {
        let Self { index, keys: leading_keys, instead } = self;
        let (filtered, filter) = match index.filter.as_deref() {
            Some(filter) => ("yes", culprit_check_kit::index_filter::readable_filter(filter)),
            None => ("no", String::new()),
        };
        let (keys, count, total) =
            (format::list(leading_keys), leading_keys.len().to_string(), ix.columns.len().to_string());
        match (instead, picked) {
            (Some((id, used)), _) => t!(
                "check.tuning_advice.create.caveat.leading_not_serving",
                index = &index.name,
                keys = keys,
                filtered = filtered,
                filter = filter,
                count = count,
                total = total,
                query = *id,
                table = &ix.table,
                used = format::list(used)
            ),
            (None, Some(p)) => t!(
                "check.tuning_advice.create.caveat.leading_picked",
                index = &index.name,
                keys = keys,
                filtered = filtered,
                filter = filter,
                count = count,
                total = total,
                query = &p.query.id,
                table = &ix.table,
                used = &p.used,
                expected = rows_expected(p.estimate)
            ),
            (None, None) => t!(
                "check.tuning_advice.create.caveat.leading_check",
                index = &index.name,
                keys = keys,
                filtered = filtered,
                filter = filter,
                count = count,
                total = total,
                table = &ix.table
            ),
        }
    }
}

/// What an index really leads with, as far as the recommended keys go: its own key order, which needn't be the
/// recommendation's.
fn leads(existing: &IndexStat, ix: &RecommendedIndex) -> String {
    format::list(&existing.key_names()[..ix.columns.len()].iter().map(|k| k.to_string()).collect::<Vec<_>>())
}

/// The heavy-query check's bar: a statement that takes this share of database time is one of the heaviest.
const HEAVY_SHARE: f64 = 0.05;

/// Pages a run from which a read that returns nothing is reading for nothing (the heavy-query check's own bar).
const NOTHING_READS: f64 = 100.0;

/// A statement behind a recommendation measured heavy and reading for nothing.
struct HeavyReader<'a> {
    query: &'a QueryStat,
    accesses: Vec<&'a PlanNode>,
    share: f64,
    pages: f64,
    rows: f64,
}

/// Of the statements behind a recommendation, the heaviest that takes a heavy query's share of database time and
/// reads at least [`NOTHING_READS`] pages a run to return less than a row: its filter keeps nothing of what it reads, so
/// an index on its keys finds its rows directly (the share kept is far under `INDEX_KEEPS_AT_MOST`). What the runs
/// measured outweighs Azure's estimate.
fn heavy_reader<'a>(
    fields: &SnapshotBaseFields,
    ix: &RecommendedIndex,
    statements: &[TableRead<'a>],
) -> Option<HeavyReader<'a>> {
    let workload = unpartitioned_workload(fields)?;
    statements.iter().find_map(|read| {
        let q = read.query;
        // A heavy query's share as every surface states it (`Workload::statement_share`).
        let share = workload.statement_share(q);
        let (pages, rows) = (q.reads_per_execution()?, q.rows_per_execution()?);
        (!q.writes_rows() && share >= HEAVY_SHARE && pages >= NOTHING_READS && rows < 1.0).then(|| HeavyReader {
            query: q,
            accesses: index_accesses(read.plan, &fields.server.database, ix),
            share,
            pages,
            rows,
        })
    })
}

/// A heavy statement behind a recommendation whose plan reads the table through `used`, picked on an estimate of
/// `estimate` rows, while `other` already leads with `keys`, columns it compares with a value.
struct PickedElsewhere<'a> {
    query: &'a QueryStat,
    other: &'a IndexStat,
    keys: Vec<String>,
    used: String,
    estimate: f64,
    pages: f64,
    rows: f64,
}

/// A heavy statement with many recorded pages beside a seek estimated at few rows, while another index leads with a
/// key it compares with a value and the seek doesn't seek on. That index can serve the predicate (unfiltered, or its
/// filter as the statement writes it); the page count proves no row misestimate or reason for the choice. The
/// heavy-query finding asks for actual measurements. `None` without a plan or a seek on the table.
fn picked_elsewhere<'a>(
    input: &ScanInput<'a, '_>,
    ix: &RecommendedIndex,
    h: &HeavyReader<'a>,
) -> Option<PickedElsewhere<'a>> {
    let seek = h.accesses.first().filter(|access| access.kind == NodeKind::Seek)?;
    let used = seek.names.index.as_ref()?.as_str().to_owned();
    let estimate = seek.est_rows_total();
    if estimate * MISESTIMATE_FACTOR > h.pages {
        return None;
    }
    let sought =
        culprit_check_kit::predicate_columns::predicate_columns(seek.seek_predicate.as_deref().unwrap_or_default());
    let is_sought = |c: &str| sought.equality.iter().chain(&sought.range).any(|s| s.eq_ignore_ascii_case(c));
    let recommended = |c: &str| ix.columns.iter().any(|k| k.eq_ignore_ascii_case(c));
    input
        .fields
        .indexes
        .iter()
        .filter(|i| i.schema.eq_ignore_ascii_case(&ix.schema) && i.table.eq_ignore_ascii_case(&ix.table))
        .filter(|i| !i.is_disabled && !i.name.eq_ignore_ascii_case(&used))
        .filter(|i| {
            culprit_check_kit::index_filter::fits_index_filter_parts(
                input.server.engine().grammar(),
                &i.table,
                i.filter.as_deref(),
                i.filter_facts.as_ref(),
                &[(h.query.id.as_str(), h.query.text.as_str())],
            )
        })
        .filter(|i| i.key_names().first().is_some_and(|k| recommended(k) && !is_sought(k)))
        .map(|i| {
            let keys: Vec<String> =
                i.key_names().into_iter().take_while(|k| recommended(k)).map(str::to_string).collect();
            (i, keys)
        })
        .max_by_key(|(i, keys)| (keys.len(), i.filter.is_none(), std::cmp::Reverse(i.columns.len())))
        .map(|(other, keys)| PickedElsewhere {
            query: h.query,
            other,
            keys,
            used,
            estimate,
            pages: h.pages,
            rows: h.rows,
        })
}

/// "1 row", "12 rows": what a plan expects a read to find.
fn rows_expected(rows: f64) -> String {
    let rows = if rows >= 10.0 { rows.round() } else { (rows * 10.0).round() / 10.0 };
    t!("check.tuning_advice.create.rows_expected", n = rows, count = format::count(rows))
}

/// A plan may also read a same-named table in another database. Keep only the
/// local accesses, in plan order, for both the seek estimate and the advice.
fn index_accesses<'a>(plan: Option<&'a PortablePlan>, database: &str, index: &RecommendedIndex) -> Vec<&'a PlanNode> {
    plan.into_iter()
        .flat_map(|plan| plan.nodes())
        .filter(|node| {
            matches!(node.kind, NodeKind::Seek | NodeKind::Scan)
                && node
                    .names
                    .relation
                    .as_ref()
                    .and_then(|name| culprit_check_kit::index_findings::relation_target_in(database, name))
                    .is_some_and(|(schema, table)| {
                        schema.eq_ignore_ascii_case(&index.schema) && table.eq_ignore_ascii_case(&index.table)
                    })
        })
        .collect()
}

fn indexes_read_through(accesses: &[&PlanNode]) -> Vec<String> {
    let mut used: Vec<String> = Vec::new();
    for index in accesses.iter().filter_map(|node| node.names.index.as_ref().map(SqlIdent::as_str)) {
        if !used.iter().any(|name| name.eq_ignore_ascii_case(index)) {
            used.push(index.to_owned());
        }
    }
    used
}

/// The enabled index on the recommendation's table that leads with the most of its keys, in any order, when one leads
/// with any: the queries behind the recommendation may already use it. The unfiltered one first, then the narrowest.
fn leading_with_some<'a>(indexes: &'a [IndexStat], ix: &RecommendedIndex) -> Option<(&'a IndexStat, Vec<String>)> {
    indexes
        .iter()
        .filter(|i| {
            i.schema.eq_ignore_ascii_case(&ix.schema) && i.table.eq_ignore_ascii_case(&ix.table) && !i.is_disabled
        })
        .filter_map(|i| {
            let keys: Vec<String> = i
                .key_names()
                .into_iter()
                .take_while(|k| ix.columns.iter().any(|c| c.eq_ignore_ascii_case(k)))
                .map(str::to_string)
                .collect();
            (!keys.is_empty()).then_some((i, keys))
        })
        .max_by_key(|(i, keys)| (keys.len(), i.filter.is_none(), std::cmp::Reverse(i.columns.len())))
}

/// Azure SQL's recommendation to drop an index nothing else flags.
pub struct DropIndex<'s> {
    r: &'s TuningRecommendation,
    ix: &'s RecommendedIndex,
    existing: &'s IndexStat,
    disable_sql: Option<culprit_model::SuggestedSql>,
    period: CounterPeriod,
}

fn drop_index_advice<'s>(
    input: &ScanInput<'s, '_>,
    r: &'s TuningRecommendation,
    ix: &'s RecommendedIndex,
) -> Option<DropIndex<'s>> {
    let name = ix.name.as_deref()?;
    // Already gone, or the unused- and duplicate-index findings already say to drop it.
    let (position, existing) = culprit_check_kit::index_findings::unique_index(
        input.fields.indexes.iter().enumerate(),
        &ix.schema,
        &ix.table,
        name,
    )?;
    if input.optimizer.catalog.covered_drop(position)? {
        return None;
    }
    let disable_sql = (input.optimizer.catalog.all_read_members() && input.can_change_index(&ix.schema, &ix.table))
        .then(|| disable_sql(input.server, r, existing))
        .flatten();
    Some(DropIndex { r, ix, existing, disable_sql, period: input.optimizer.catalog.reading().period })
}

pub(super) fn drop_index_words(d: &DropIndex<'_>, taken_at: &str) -> Words {
    let DropIndex { r, ix, existing, disable_sql, period } = d;
    let mut f = Words {
        title: t!("check.tuning_advice.drop.title", index = &existing.name, table = &ix.table),
        ..Words::default()
    };
    let reason = r.reason.as_deref().filter(|s| !s.is_empty());
    let summary_message = culprit_model::message!(
        "check.tuning_advice.drop.summary",
        index = &existing.name,
        reasoned = culprit_model::i18n::MessageValue::keyword(if reason.is_some() { "yes" } else { "no" }),
        reason = reason.map_or_else(
            || culprit_model::i18n::MessageValue::Text(String::new()),
            |s| culprit_model::i18n::MessageValue::EngineError(s.to_owned())
        ),
        dated = culprit_model::i18n::MessageValue::keyword(if r.valid_since.is_some() { "yes" } else { "no" }),
        since = r.valid_since.as_deref().map(|s| format::friendly_date(s, taken_at)).unwrap_or_default(),
        counted = culprit_model::i18n::MessageValue::keyword(if existing.reads.is_some() { "yes" } else { "no" }),
        reads = existing
            .reads
            .map(culprit_model::i18n::MessageValue::Count)
            .unwrap_or_else(|| culprit_model::i18n::MessageValue::Text(String::new())),
        counted_since = existing.reads.map(|_| period.say()).unwrap_or_default()
    );
    f.summary = summary_message.render();
    if reason.is_some() {
        f.messages.summary = Some(summary_message);
    }
    f.impact_label = t!("check.tuning_advice.azure_recommended");
    if let Some(sql) = disable_sql {
        f.fix = Some(Fix { summary: t!("check.tuning_advice.drop.fix"), sql: Some(sql.clone()), cost: None });
        f.verify = vec![t!("check.tuning_advice.drop.verify", table = &ix.table)];
    } else {
        f.fix = Some(Fix { summary: t!("check.tuning_advice.drop.scope.fix"), sql: None, cost: None });
        f.verify = vec![t!("check.tuning_advice.drop.scope.verify")];
    }
    if let Some(definition) = &existing.definition {
        f.caveats.push(t!("check.tuning_advice.drop.caveat.definition", definition = definition));
    }
    f
}

fn unpartitioned_workload(fields: &SnapshotBaseFields) -> Option<&Workload> {
    let workload = fields.workload.as_ref()?;
    let catalog = workload.population_catalog.as_ref()?;
    (workload.kind() == Some(WorkloadKind::IntervalHistory)
        && QueryStoreScope::Local.qualifies(catalog, workload.population.as_ref()))
    .then_some(workload)
}

impl CreateIndex<'_> {
    fn has_action(&self) -> bool {
        self.create_sql.is_some() && matches!(self.advice, Advice::Create { .. } | Advice::Widen { .. })
    }
}

pub(super) fn create_index_evidence(c: &CreateIndex<'_>) -> Decision<()> {
    let target = format!("{}.{}", c.ix.schema, c.ix.table);
    let mut result = tuning_decision(create_index_subject_key(&target, &c.ix.columns), SubjectKind::Table, target);
    let score = c.r.score.filter(|score| score.is_finite());
    result.evidence.impact.score = ScoreBasis::Explicit(base_score(c.severity) + score.unwrap_or_default() / 10.0);
    result.evidence.queries = query_refs(c.filtering.iter().take(LISTED).map(|row| row.query));
    if let Some(score) = score {
        result.evidence.metrics.push(metric(key!("check.tuning_advice.metric.azure_score"), score, Unit::Count));
    }
    if let Some(rows) = c.rows.filter(|rows| rows.is_finite()) {
        result.evidence.metrics.push(metric(key!("check.tuning_advice.metric.rows_in_table"), rows, Unit::Rows));
    }
    result.facts.index_advice = Some(IndexAdviceRole::Add);
    if c.low.is_some() || !c.has_action() {
        result.facts.advice.disposition = AdviceDisposition::NoChange;
    }
    if c.has_action() {
        result.facts.fix_kind = Some(if c.widen { FixActionKind::AlterIndex } else { FixActionKind::CreateIndex });
    }
    result
}

pub(super) fn create_index_verdict(c: &CreateIndex<'_>) -> Verdict {
    index_verdict(c.severity, c.has_action())
}

pub(super) fn drop_index_evidence(d: &DropIndex<'_>) -> Decision<()> {
    let target = format!("{}.{}", d.ix.schema, d.ix.table);
    let mut result = tuning_decision(
        drop_index_subject_key(&target, &d.existing.name),
        SubjectKind::Index,
        format!("{target}.{}", d.existing.name),
    );
    let score = d.r.score.filter(|score| score.is_finite()).unwrap_or_default();
    result.evidence.impact.score = ScoreBasis::Explicit(base_score(Severity::Low) + score / 20.0);
    if let Some(size) = d.existing.size_bytes.filter(|size| size.is_finite()) {
        result.evidence.metrics.push(metric(key!("common.metric.size"), size, Unit::Bytes));
    }
    if let Some(reads) = d.existing.reads.filter(|reads| reads.is_finite()) {
        result.evidence.metrics.push(metric(key!("common.metric.reads"), reads, Unit::Count));
    }
    result.facts.index_advice = Some(IndexAdviceRole::Cleanup);
    result.facts.fix_kind = d.disable_sql.is_some().then_some(FixActionKind::AlterIndex);
    result
}

pub(super) fn drop_index_verdict(d: &DropIndex<'_>) -> Verdict {
    index_verdict(Severity::Low, d.disable_sql.is_some())
}

fn index_verdict(severity: Severity, has_action: bool) -> Verdict {
    Verdict {
        actionability: if has_action { Actionability::default() } else { Actionability::Information },
        ..verdict(Category::Indexes, severity, Confidence::Medium)
    }
}

fn create_sql(
    server: ResolvedServer<'_>,
    recommendation: &TuningRecommendation,
    index: &RecommendedIndex,
    include: &[String],
) -> Option<culprit_model::SuggestedSql> {
    let name = index.name.clone().unwrap_or_else(|| format!("ix_{}_{}", index.table, index.columns.join("_")));
    let name = SqlIdent::new(name).ok()?;
    let schema = SqlIdent::new(&index.schema).ok()?;
    let table = SqlIdent::new(&index.table).ok()?;
    let keys = index.columns.iter().map(SqlIdent::new).collect::<Result<Vec<_>>>().ok()?;
    let includes = include.iter().map(SqlIdent::new).collect::<Result<Vec<_>>>().ok()?;
    let request = QueryStoreRequest::Create(RecommendedCreate {
        target: IndexTarget { schema: &schema, table: &table, name: &name },
        keys: &keys,
        original_includes: &[],
        includes: &includes,
        original_script: None,
        advice: CreateAdvice::Manual,
    });
    assess_query_store_command(server, recommendation.state.as_deref(), request).ok()??.sql()
}

fn disable_sql(
    server: ResolvedServer<'_>,
    recommendation: &TuningRecommendation,
    index: &IndexStat,
) -> Option<culprit_model::SuggestedSql> {
    let schema = SqlIdent::new(&index.schema).ok()?;
    let table = SqlIdent::new(&index.table).ok()?;
    let name = SqlIdent::new(&index.name).ok()?;
    let request = QueryStoreRequest::Disable {
        target: IndexTarget { schema: &schema, table: &table, name: &name },
        read_members: ReadMemberCoverage::Complete,
    };
    assess_query_store_command(server, recommendation.state.as_deref(), request).ok()??.sql()
}

fn with_widening<T>(
    server: ResolvedServer<'_>,
    index: &IndexStat,
    columns: &[String],
    finish: impl FnOnce(WideningDecision<'_>, IndexTarget<'_>, &[SqlIdent]) -> T,
) -> Result<T> {
    let schema = SqlIdent::new(&index.schema)?;
    let table = SqlIdent::new(&index.table)?;
    let name = SqlIdent::new(&index.name)?;
    let target = IndexTarget { schema: &schema, table: &table, name: &name };
    let keys = index
        .columns
        .iter()
        .map(|key| {
            let (column, descending) = key.strip_suffix(" DESC").map_or((key.as_str(), false), |column| (column, true));
            Ok(IndexKey { column: SqlIdent::new(column)?, descending })
        })
        .collect::<Result<Vec<_>>>()?;
    let identifiers = |names: &[String]| names.iter().map(SqlIdent::new).collect::<Result<Vec<_>>>();
    let includes = identifiers(&index.include)?;
    let requested = identifiers(columns)?;
    let existing = ExistingIndex {
        target,
        keys: &keys,
        includes: &includes,
        filter: index.filter.as_deref().map_or(IndexFilter::Unfiltered, IndexFilter::CatalogPredicate),
        unique: index.is_unique,
        clustered: index.is_clustered,
        primary_key: index.is_primary_key,
        disabled: index.is_disabled,
        size_bytes: index.size_bytes,
    };
    Ok(finish(assess_widening(server, &existing, &requested)?, target, &requested))
}
