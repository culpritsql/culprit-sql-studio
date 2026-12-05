//! The `scan-heavy` check: Large tables that queries read in full many times a day, from the table scan counters.

use super::*;
use crate::analysis::checks::indexes::diagnosis::{
    IndexCase, IndexDecision, IndexMetric, index_diagnosis, legacy_finding, set_label,
};
use crate::analysis::checks::indexes::{
    IndexWriteCost,
    diagnosis::share_words,
    wording::{BetweenScans, CounterPeriod, counter_rate_basis},
};
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::plan_presentation::PlanInput;
use crate::analysis::support::{check_monitoring_query, check_queries_touching};
use culprit_check_kit::Tense;
use culprit_check_kit::{Applicability, CheckDecl, Decision, ScoreBasis, Words};
use culprit_model::t;

pub fn scan_heavy_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    declaration().info(roster.engines(), t!("check.scan_heavy.info.title"), t!("check.scan_heavy.info.description"))
}

check!(
    ScanHeavyCheck: scan_heavy_info, select = roster,
    decide = scan_heavy_tables, policy = plans,
    render = scan_heavy_finding,
    case<'s> = ScanHeavy<'s>,
    evidence = &[Evidence::Tables(crate::analysis::evidence::TableMeasure::Scans)],
);

/// Full-table reads and rows read without an index since the counters started, and the days that covers. A full read
/// is the table's rows read once: PostgreSQL's `seq_scan` counts a scan once for every process that runs it (each
/// parallel worker and the leader) and again on every rescan, and counts a scan a LIMIT stopped early as a whole one,
/// so the rows it read, divided by the table's rows, is the count to say when it is lower.
pub(crate) fn full_scans_measured(snapshot: &Snapshot, t: &crate::TableStat) -> Option<(f64, f64, f64)> {
    let days = counter_days_for_rate(snapshot)?;
    let rows = t.rows.filter(|r| *r >= 50_000.0)?;
    let scanned = t.seq_rows_read?;
    let full_reads = (scanned / rows).round();
    let scans = t.seq_scans.map_or(full_reads, |n| n.min(full_reads));
    Some((scans, scanned, days))
}

/// A statement with no WHERE: a GROUP BY or a report over the whole table, an UPDATE of every row. It reads the table
/// in full by what it asks for; its sort, grouping or result size is another finding's.
fn reads_every_row(q: &QueryStat) -> bool {
    !mentions_word(&q.text, "where")
}

/// The captured statements that read a table in full: their plan scans it, or, without a plan, they read or change rows
/// of it (SELECT, UPDATE, DELETE, MERGE) and name it. A statement that seeks the table through an index, or only
/// inserts into it, isn't behind its full reads, so its time isn't theirs. The check sets apart those with no WHERE
/// ([`reads_every_row`]), which read every row on purpose, and lists the rest; the index advisor lists what it lists.
fn reading_in_full(q: &QueryStat, plan: Option<PlanInput<'_>>, schema: &str, table: &str) -> bool {
    let qualified = format!("{schema}.{table}").to_ascii_lowercase();
    let names_table = |object: &str| {
        let o = object.to_ascii_lowercase().replace(['[', ']', '"', '`'], "");
        o == qualified || o.ends_with(&format!(".{qualified}")) || o == table.to_ascii_lowercase()
    };
    match plan {
        Some(plan) => plan
            .wire()
            .nodes()
            .iter()
            .any(|n| n.kind == crate::NodeKind::Scan && n.object.as_deref().is_some_and(names_table)),
        None => {
            let verb = q.text.trim_start_matches(|c: char| c.is_whitespace() || c == '(').to_ascii_lowercase();
            ["select", "with", "update", "delete", "merge"].iter().any(|v| verb.starts_with(v))
        }
    }
}

/// What a statement's runs say about reading a table of `table_rows` rows in full, where the engine counts the rows
/// each statement examined (MySQL and MariaDB): under a tenth of the table a run, it reaches the rows through an index
/// (`Some(false)`); half of it or more a run, from a statement that names no other table, it reads it in full
/// (`Some(true)`). `None` where the counts can't say: another engine, no count, a join (its rows examined are every
/// table's), or anything in between.
fn examined_reads_whole(access: crate::EngineAccess, q: &QueryStat, table_rows: f64) -> Option<bool> {
    if access.profile().statement_metrics().reads != crate::ReadUnit::RowsExamined || table_rows <= 0.0 {
        return None;
    }
    let examined = q.reads_per_execution()?;
    if examined < table_rows * 0.1 {
        return Some(false);
    }
    let one_table = crate::sql::tables_in_for_grammar(&q.text, access.grammar()).len() == 1;
    (examined >= table_rows * 0.5 && one_table).then_some(true)
}

/// The sentence for statements with no WHERE that read the table in full: on purpose, and nothing an index on a
/// filter changes. They aren't listed with the finding (its fix is about filters), so it names them.
fn on_purpose(whole: &[&QueryStat]) -> Option<String> {
    let ids: Vec<String> = whole.iter().map(|q| q.id.clone()).collect();
    match whole {
        [] => None,
        [one] => {
            let handle = query_handle(one);
            let mut chars = handle.chars();
            let handle =
                chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default();
            Some(t!("check.scan_heavy.summary.whole_one", handle = handle, id = &ids[0]))
        }
        many => {
            Some(t!("check.scan_heavy.summary.whole_many", count = many.len().to_string(), ids = format::list(&ids)))
        }
    }
}

/// A large table read in full over and over, and what its finding concludes.
pub struct ScanHeavy<'s> {
    period: CounterPeriod,
    between_scans: BetweenScans,
    write_cost: Option<IndexWriteCost>,
    generic_plans: bool,
    table: &'s crate::TableStat,
    /// Full reads, and rows read without an index, since the counters started, over these days.
    full_reads: f64,
    rows_read: f64,
    days: f64,
    /// Said a day (over 20 hours of counters), otherwise as counted.
    measured: bool,
    /// The statements listed with it all stopped running: told in the past.
    stopped: bool,
    /// The captured statements shown reading it in full, and how they show it.
    proven: Vec<&'s QueryStat>,
    shown: Option<Shown>,
    /// Statements without a captured plan that may read it in full.
    unplanned: Vec<&'s QueryStat>,
    /// Statements with no WHERE: they read it in full on purpose.
    whole: Vec<&'s QueryStat>,
    /// Some captured statement names it (and reaches it through an index).
    named: bool,
    /// The share of database time of the statements behind the full reads, where it comes to something.
    impact: Option<QueryImpact>,
    severity: Severity,
    /// Its score without such a share.
    score: f64,
    confidence: Confidence,
}

/// How the captured statements show they read a table in full.
enum Shown {
    /// One plan scans it.
    Plan,
    /// Their plans scan it.
    Plans,
    /// One statement examines about the whole table a run: these rows.
    Rows(f64),
    /// Each examines half its rows or more a run.
    ManyRows,
    /// By their plans, or by the rows they examine.
    Both,
}

fn scan_heavy_tables<'s>(
    snapshot: &'s Snapshot,
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> Vec<ScanHeavy<'s>> {
    let planned: Vec<(String, String)> = scan_groups_in(snapshot, access, Some(plans))
        .into_iter()
        .map(|g| (g.schema.to_ascii_lowercase(), g.table.to_ascii_lowercase()))
        .collect();
    let mut out = Vec::new();
    // A statement that reads every partition reads each one in full: judged per partition it would be one finding per
    // partition for one cause.
    for t in snapshot.tables.iter().filter(|t| t.partition_of.is_none()) {
        let Some((scans_total, read_total, days)) = full_scans_measured(snapshot, t) else { continue };
        // Judged per day; said per day only over 20 hours of counters, otherwise as counted.
        let (scans, rows_read) = (scans_total / days, read_total / days);
        let measured = counters_measure_a_day_in(snapshot, days, access.profile());
        if scans < 50.0 || rows_read < 5_000_000.0 {
            continue;
        }
        // A captured plan already names the filter and the index to add: the filtered-scan finding says it better.
        if planned.contains(&(t.schema.to_ascii_lowercase(), t.name.to_ascii_lowercase())) {
            continue;
        }
        let touching: Vec<_> = check_queries_touching(snapshot, &t.schema, &t.name, access.grammar(), Some(plans))
            .filter(|(q, plan)| !check_monitoring_query(q, *plan))
            .collect();
        let (whole, scanning): (Vec<_>, Vec<_>) = touching
            .iter()
            .copied()
            .filter(|(q, plan)| reading_in_full(q, *plan, &t.schema, &t.name))
            .partition(|(q, _)| reads_every_row(q));
        // A plan that scans it shows the full read, and so do the rows a statement examined on MySQL when they are about
        // the whole table. A statement without either may as well seek it (most reads by key do): listed to explain,
        // but its time isn't counted as the scans' cost; and one whose rows examined are a sliver of the table reaches
        // them through an index, so it isn't listed at all.
        let table_rows = t.rows.unwrap_or(0.0);
        let (by_plan, rest): (Vec<_>, Vec<_>) = scanning.iter().copied().partition(|(_, plan)| plan.is_some());
        let by_plan: Vec<_> = by_plan.into_iter().map(|(q, _)| q).collect();
        let (by_rows, unplanned): (Vec<&QueryStat>, Vec<&QueryStat>) = rest
            .into_iter()
            .map(|(q, _)| q)
            .filter(|q| examined_reads_whole(access, q, table_rows) != Some(false))
            .partition(|q| examined_reads_whole(access, q, table_rows) == Some(true));
        let proven: Vec<&QueryStat> = by_plan.iter().chain(&by_rows).copied().collect();
        // How the proven ones show it: their plans, the rows they examine, or both.
        let shown = (!proven.is_empty()).then(|| match (by_plan.is_empty(), by_rows.as_slice()) {
            (false, []) if proven.len() == 1 => Shown::Plan,
            (false, []) => Shown::Plans,
            (true, [q]) => Shown::Rows(q.reads_per_execution().unwrap_or(0.0)),
            (true, _) => Shown::ManyRows,
            (false, _) => Shown::Both,
        });
        // Statements with no WHERE are behind full reads too, but on purpose. When the query history has nothing else
        // that reads it in full and their plans read it whole as often as it was read in full, the reads are theirs, and
        // no index on a filter has anything to remove.
        let whole_runs: f64 = whole.iter().filter(|(_, plan)| plan.is_some()).map(|(q, _)| q.executions).sum();
        if scanning.is_empty() && !whole.is_empty() && whole_runs >= scans_total {
            continue;
        }
        // Read in full by statements that all stopped running: told in the past, as the finding then is.
        let listed: Vec<&QueryStat> = proven.iter().chain(&unplanned).copied().take(5).collect();
        // Only the statements whose plans read it in full are behind the scans, and their time is the cost.
        let impact = query_impact(snapshot, &proven).filter(|i| i.share >= 0.005);
        let severity = match &impact {
            // Their share and the amount it comes to, on one basis (Culprit's scans where they measured them).
            Some(i) => severity_for_statement_share(snapshot, &proven, i.share),
            None if rows_read >= 1e9 => Severity::Medium,
            None => Severity::Low,
        };
        out.push(ScanHeavy {
            period: CounterPeriod::from_snapshot(snapshot, access),
            between_scans: BetweenScans::for_snapshot(snapshot),
            write_cost: IndexWriteCost::from_snapshot(snapshot, access, &t.schema, &t.name),
            generic_plans: access.profile().plans_may_be_generic(),
            table: t,
            full_reads: scans_total,
            rows_read: read_total,
            days,
            measured,
            stopped: crate::analysis::all_stopped(snapshot, &listed),
            confidence: if proven.is_empty() { Confidence::Low } else { Confidence::Medium },
            shown,
            proven,
            unplanned,
            whole: whole.into_iter().map(|(q, _)| q).collect(),
            named: !touching.is_empty(),
            impact,
            severity,
            score: base_score(severity) + (rows_read.log10() - 6.0).max(0.0) * 3.0,
        });
    }
    out
}

fn declaration() -> CheckDecl {
    let mut declaration =
        CheckDecl::new(culprit_model::CheckId::parse("scan-heavy").expect("literal check id"), Category::Indexes);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().scan_heavy);
    declaration.capabilities = &[Capability::TableStats];
    declaration.requires = &[culprit_check_kit::evidence::Requirement::Observed(
        crate::analysis::checks::indexes::diagnosis::has_table_scans,
    )];
    declaration.refine_role = Some(crate::FindingRole::ScanHeavy);
    declaration.explains_elapsed_time = Some(crate::ElapsedTimeExplanation::Direct);
    declaration
}

index_diagnosis!(
    ScanHeavyDiagnosis,
    ScanHeavy,
    declaration,
    scan_heavy_tables,
    scan_heavy_finding_decision,
    word_scan_heavy,
    plans
);

fn scan_heavy_finding(snapshot: &Snapshot, case: ScanHeavy<'_>) -> Finding {
    legacy_finding(&declaration(), scan_heavy_finding_decision(snapshot, case), word_scan_heavy)
}

fn scan_heavy_finding_decision<'s>(_snapshot: &'s Snapshot, s: ScanHeavy<'s>) -> Decision<IndexCase<ScanHeavy<'s>>> {
    let t = s.table;
    let table_name = t.qualified();
    let (scans, rows_read) = (s.full_reads / s.days, s.rows_read / s.days);
    let mut decision = IndexDecision::new(&table_name, subject(SubjectKind::Table, &table_name));
    decision.facts.focuses_plan_view = true;
    decision.facts.workload_dependency = Some(crate::WorkloadDependency::CurrentStatements);
    decision.severity = s.severity;
    decision.confidence = s.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(s.score);
    if let Some(impact) = &s.impact {
        decision.set_query_impact(impact.share, impact.per_day_ms);
    }
    decision.rate_basis = counter_rate_basis(s.measured, s.days);
    decision.tense = if s.stopped { Tense::Historical } else { Tense::Current };
    decision.evidence.queries = query_refs(&s.proven.iter().chain(&s.unplanned).copied().take(5).collect::<Vec<_>>());
    if s.measured {
        decision.metrics.push(IndexMetric::said(
            crate::key!("check.scan_heavy.metric.full_reads_per_day"),
            scans,
            Unit::Count,
        ));
        decision.metrics.push(IndexMetric::said(
            crate::key!("check.scan_heavy.metric.rows_read_per_day"),
            rows_read,
            Unit::Rows,
        ));
    } else {
        decision.metrics.push(IndexMetric::said(
            crate::key!("check.scan_heavy.metric.full_reads"),
            s.full_reads,
            Unit::Count,
        ));
        decision.metrics.push(IndexMetric::said(
            crate::key!("check.scan_heavy.metric.rows_read"),
            s.rows_read,
            Unit::Rows,
        ));
    }
    if let Some(rows) = t.rows {
        decision.metrics.push(IndexMetric::said(crate::key!("common.metric.rows_in_table"), rows, Unit::Rows));
    }
    decision.facts.advice.disposition = crate::AdviceDisposition::GatherRuntimeEvidence;
    decision.facts.advice.running_totals_explained = true;
    decision.finish(s)
}

fn word_scan_heavy(s: &ScanHeavy<'_>) -> Words {
    let t = s.table;
    let table_name = t.qualified();
    let rows_read = s.rows_read / s.days;
    let mut words = Words::default();
    let how_often = s.period.how_many(s.full_reads, s.days, crate::key!("common.noun.time"), s.measured);
    let tense = if s.stopped { "past" } else { "present" };
    words.title = if s.measured {
        t!(
            "check.scan_heavy.title.per_day",
            table = &t.name,
            tense = tense,
            how_many = &how_often,
            rows_read = format::count(rows_read)
        )
    } else {
        t!(
            "check.scan_heavy.title.counted",
            table = &t.name,
            tense = tense,
            how_many = &how_often,
            rows_read = format::count(s.rows_read)
        )
    };
    let read = if s.measured {
        t!(
            "check.scan_heavy.summary.read_per_day",
            table = &table_name,
            rows = format::count(t.rows.unwrap_or(0.0)),
            how_many = &how_often,
            since = s.period.say(),
            rows_read = format::count(rows_read)
        )
    } else {
        t!(
            "check.scan_heavy.summary.read",
            table = &table_name,
            rows = format::count(t.rows.unwrap_or(0.0)),
            how_many = &how_often,
            rows_read = format::count(s.rows_read)
        )
    };
    let mut summary = vec![read];
    let on_purpose = on_purpose(&s.whole);
    if let Some(shown) = &s.shown {
        let shown = match shown {
            Shown::Plan => t!("check.scan_heavy.shown.plan"),
            Shown::Plans => t!("check.scan_heavy.shown.plans"),
            Shown::Rows(rows) => t!("check.scan_heavy.shown.rows", rows = format::count(*rows)),
            Shown::ManyRows => t!("check.scan_heavy.shown.many_rows"),
            Shown::Both => t!("check.scan_heavy.shown.both"),
        };
        let proven = s.proven.len().to_string();
        summary.push(if s.unplanned.is_empty() {
            t!("check.scan_heavy.summary.proven", proven = proven, shown = shown)
        } else {
            t!(
                "check.scan_heavy.summary.proven_and_unplanned",
                proven = proven,
                shown = shown,
                unplanned = s.unplanned.len().to_string()
            )
        });
        summary.extend(on_purpose);
    } else if !s.unplanned.is_empty() {
        summary.push(t!("check.scan_heavy.summary.unplanned", unplanned = s.unplanned.len().to_string()));
        summary.extend(on_purpose);
    } else if let Some(on_purpose) = on_purpose {
        summary.push(on_purpose);
        summary.push(t!("check.scan_heavy.summary.rest_elsewhere"));
    } else if s.named {
        summary.push(t!("check.scan_heavy.summary.through_index"));
    } else {
        summary.push(t!("check.scan_heavy.summary.unnamed"));
    }
    words.summary = summary.join(" ");
    if let Some(impact) = &s.impact {
        share_words(&mut words, impact);
    } else {
        set_label(
            &mut words,
            if s.measured {
                t!("check.scan_heavy.impact.rows_per_day", rows = format::count(rows_read))
            } else {
                t!("check.scan_heavy.impact.rows", rows = format::count(s.rows_read))
            },
        );
    }
    let generic = if s.generic_plans { "yes" } else { "no" };
    let has_queries = !(s.proven.is_empty() && s.unplanned.is_empty());
    let explain = if !has_queries {
        t!("check.scan_heavy.fix.unlisted", generic = generic)
    } else {
        t!("check.scan_heavy.fix.listed", generic = generic)
    };
    words.fix = Some(Fix {
        summary: [
            explain,
            t!("check.scan_heavy.fix.measure", share = format::percent(crate::plan::INDEX_KEEPS_AT_MOST)),
        ]
        .join(" "),
        sql: None,
        // No SQL creates an index here: the cost line names the one the reader would add.
        cost: s.write_cost.as_ref().map(|cost| cost.word(&t!("check.scan_heavy.fix_cost_index"))),
    });
    // The counters keep totals since they started, so a day moves a rate over weeks by a hair: what shows the
    // change is what they grow by between two scans.
    words.verify = vec![match t.index_scans {
        Some(n) => t!(
            "check.scan_heavy.verify.counters_with_index_scans",
            table = &t.name,
            full_reads = format::count(s.full_reads),
            index_scans = format::count(n)
        ),
        None => t!("check.scan_heavy.verify.counters", table = &t.name, full_reads = format::count(s.full_reads)),
    }];
    if has_queries {
        let n = (s.proven.len() + s.unplanned.len()).min(5);
        let verify = s
            .between_scans
            .verify(&t!("check.scan_heavy.verify.queries", n = n), &t!("check.scan_heavy.verify.cheaper", n = n))
            .unwrap_or_else(|| t!("check.scan_heavy.verify.rescan", n = n));
        words.verify.push(t!("check.scan_heavy.verify.either_fix", verify = verify));
    }
    words.caveats.push(t!("check.scan_heavy.caveat.counters"));
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CheckEngines, EngineAccess, NodeKind};

    #[test]
    fn a_direct_admitted_check_treats_an_excluded_plan_as_absent() {
        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES);
        snapshot.pressure.get_or_insert_with(Default::default).uptime_hours = Some(240.0);
        snapshot.tables.retain(|table| table.name == "orders");
        let table = &mut snapshot.tables[0];
        table.seq_scans = Some(1_000.0);
        table.rows = Some(100_000.0);
        table.seq_rows_read = Some(100_000_000.0);
        let mut query = snapshot.queries().iter().find(|q| q.plan.is_some()).unwrap().clone();
        query.id = "orders-read".into();
        query.text = "SELECT * FROM public.orders JOIN pg_class ON true WHERE customer_id = $1".into();
        let plan = query.plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.engine = crate::engine_ids::YUGABYTE;
            plan.root.kind = NodeKind::Scan;
            plan.root.object = Some("public.orders".into());
            plan.root.children.clear();
        });
        // Using the excluded engine's policy would classify this query as monitoring.
        assert!({
            let query: &crate::QueryStat = &query;
            let roster = query
                .plan
                .as_ref()
                .map(|plan| culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap());
            let plans = roster.as_ref().map(|r| crate::CheckEngines::Admitted(r).plans());
            crate::analysis::support::check_monitoring_query(
                query,
                crate::analysis::support::check_query_plan(query, plans),
            )
        });
        snapshot.workload.as_mut().unwrap().queries = vec![query];

        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let access = EngineAccess::admitted(roster.require(&crate::engine_ids::POSTGRES).unwrap());
        let plans = CheckEngines::Admitted(&roster).plans();
        let with_excluded_plan = ScanHeavyCheck.run_in(&snapshot, access, plans);
        assert_eq!(with_excluded_plan.len(), 1);
        assert_eq!(with_excluded_plan[0].queries[0].id, "orders-read");

        snapshot.workload.as_mut().unwrap().queries[0].plan = None;
        let without_plan = ScanHeavyCheck.run_in(&snapshot, access, plans);
        assert_eq!(serde_json::to_value(with_excluded_plan).unwrap(), serde_json::to_value(without_plan).unwrap(),);
    }
}
