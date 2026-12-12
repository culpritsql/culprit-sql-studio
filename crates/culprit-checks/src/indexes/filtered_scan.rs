//! Qualify plan timings and the permitted index action for selective scans.
use super::*;
use culprit_check_kit::Tense;
use culprit_model::finding::{
    Actionability, ElapsedTimeExplanation, FindingRole, IndexAdviceRole, NothingToCheck, QueryRef, WorkloadDependency,
};
use culprit_model::plan::{PlanRelationName, PortablePlan};
use culprit_model::workload::QueryStat;
use filter_groups::{ScanGroup, same_keys};
use wording::{BetweenScans, IndexWriteCost};

pub struct QueryImpact {
    pub share: f64,
    pub per_day_ms: Option<f64>,
}

pub trait Measurements<'a>: Send + Sync {
    fn groups(&self) -> Vec<ScanGroup<'a, QueryStat>>;
    fn plan(&self, query: &QueryStat) -> Option<&'a PortablePlan>;
    fn impact(&self, queries: &[&QueryStat]) -> Option<QueryImpact>;
    fn severity(&self, queries: &[&QueryStat], time_ms: f64, share: f64) -> Severity;
    fn history(&self, query: &QueryStat) -> bool;
    fn disabled(&self, group: &ScanGroup<'_, QueryStat>) -> Option<&'a IndexStat>;
    fn relation_target(&self, relation: &PlanRelationName) -> Option<(String, String)>;
    fn omit_large(&self, schema: &str, table: &str, include: &mut Vec<String>) -> Option<Message>;
    fn create_sql(
        &self,
        schema: &str,
        table: &str,
        keys: &[String],
        include: &[String],
    ) -> Option<culprit_model::AdviceSql>;
    fn restore(&self, index: &IndexStat, include: &[String]) -> Fix;
    fn write_cost(&self, schema: &str, table: &str) -> Option<IndexWriteCost>;
    fn engine_cost(&self) -> Option<Message>;
}

pub struct FilteredCheck<'a, M> {
    base: &'a SnapshotBase,
    host: M,
    declaration: CheckDecl,
}

impl<'a, M: Measurements<'a>> FilteredCheck<'a, M> {
    pub fn bind(base: &'a SnapshotBase, host: M, id: culprit_model::CheckId) -> Self {
        Self { base, host, declaration: declaration(id) }
    }
}

impl<'a, M: Measurements<'a>> Diagnosis for FilteredCheck<'a, M> {
    type Case<'s> = IndexCase<FilteredScan<'a>>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        if !std::ptr::eq(scan.base(), self.base) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(self
            .host
            .groups()
            .into_iter()
            .filter_map(|group| qualify(self.base, &self.host, group))
            .map(decision)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        case.verdict
    }
    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        case.words(|value| word_filtered_scan(value, &self.host))
    }
}
impl<'a, M: Measurements<'a>> culprit_check_kit::Check for FilteredCheck<'a, M> {
    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }
    fn run(&self, scan: &Scan<'_>) -> Result<Vec<culprit_check_kit::Finding>> {
        culprit_check_kit::run_diagnosis(self, scan)
    }
}

fn qualify<'a>(
    base: &'a SnapshotBase,
    host: &dyn Measurements<'a>,
    group: ScanGroup<'a, QueryStat>,
) -> Option<FilteredScan<'a>> {
    let queries: Vec<_> = group.queries.iter().map(|(query, _)| *query).collect();
    let impact = host.impact(&queries)?;
    let time_ms = group
        .queries
        .iter()
        .map(|(query, node)| {
            let part = host.plan(query).filter(|plan| plan.weighed()).and_then(|plan| {
                let total = plan.total_cost.max(plan.root.subtree_cost);
                let node = plan.nodes().into_iter().find(|row| row.id == *node)?;
                (total > 0.0).then(|| (node.subtree_cost.max(node.self_cost) / total).clamp(0.0, 1.0))
            });
            query.total_time_ms * part.unwrap_or(1.0)
        })
        .sum::<f64>();
    let fields = base.fields();
    let total = fields.workload.as_ref().map_or(0.0, |w| w.total_time_ms);
    let share = if total > 0.0 { (time_ms / total).min(impact.share) } else { impact.share };
    let severity = host.severity(&queries, time_ms, share);
    let history = queries.iter().all(|query| host.history(query));
    let disabled = host.disabled(&group);
    let foreign_key = fields.foreign_keys.iter().find(|fk| {
        fk.schema.eq_ignore_ascii_case(&group.schema)
            && fk.table.eq_ignore_ascii_case(&group.table)
            && !fk.columns.is_empty()
            && fk.columns.iter().all(|column| group.keys.iter().any(|key| key.eq_ignore_ascii_case(column)))
    });
    let gone = history
        && !fields.tables.is_empty()
        && !fields.tables.iter().any(|row| row.name.eq_ignore_ascii_case(&group.table));
    let dropped = group.keys.first().and_then(|first| dropped_index(base, &group.schema, &group.table, first));
    let mut include = Vec::new();
    for hint in queries.iter().filter_map(|query| host.plan(query)).flat_map(|plan| &plan.index_hints) {
        let Some((schema, table)) = hint.target.as_ref().and_then(|name| host.relation_target(name)) else { continue };
        let keys: Vec<_> = hint.equality.iter().chain(&hint.inequality).map(ToString::to_string).collect();
        if schema.eq_ignore_ascii_case(&group.schema)
            && table.eq_ignore_ascii_case(&group.table)
            && same_keys(&group.keys, &keys)
        {
            for column in &hint.include {
                if !group.keys.iter().chain(&include).any(|key| key.eq_ignore_ascii_case(column.as_str())) {
                    include.push(column.as_str().to_owned());
                }
            }
        }
    }
    let large = host.omit_large(&group.schema, &group.table, &mut include);
    let create_sql = if gone || disabled.is_some() {
        None
    } else {
        host.create_sql(&group.schema, &group.table, &group.keys, &include)
    };
    Some(FilteredScan {
        catalog_rows: base.table(&group.schema, &group.table).and_then(|row| row.rows),
        between_scans: BetweenScans::new(
            fields.workload.as_ref().filter(|w| !w.is_windowed()).map(|w| w.source_message()),
        ),
        index_cost: (!gone && disabled.is_none()).then(|| host.write_cost(&group.schema, &group.table)).flatten(),
        engine_cost: host.engine_cost(),
        create_sql,
        group,
        impact,
        severity,
        confidence: Confidence::High,
        history,
        disabled,
        foreign_key,
        gone,
        dropped,
        include,
        large,
    })
}

fn has_plan_evidence(scan: &Scan<'_>) -> bool {
    scan.base()
        .fields()
        .workload
        .as_ref()
        .is_some_and(|work| !work.queries.is_empty() && work.queries.iter().all(|query| query.plan.is_some()))
}

struct DroppedIndex {
    /// The key and the index's name, as the statement wrote them (without brackets or quotes, in lowercase).
    key: String,
    name: String,
    /// The statement, as far as 200 characters, and where the workload recorded it.
    statement: String,
    source: String,
    first_seen: Option<String>,
}

/// The index led by `first_key` that a statement in the workload created (`CREATE [UNIQUE] [NONCLUSTERED] INDEX
/// [CONCURRENTLY] [IF NOT EXISTS] <name> ON <table> (<first key>, …)`) and the catalog doesn't hold now: it existed,
/// and was dropped. `None` when the workload shows no such statement, or the index is still there.
fn dropped_index(snapshot: &SnapshotBase, schema: &str, table: &str, first_key: &str) -> Option<DroppedIndex> {
    let clean = |w: &str| w.replace(['[', ']', '"', '`'], "").to_ascii_lowercase();
    let (schema, table, first_key) = (schema.to_ascii_lowercase(), table.to_ascii_lowercase(), clean(first_key));
    let source = snapshot.fields().workload.as_ref()?.source.clone();
    snapshot.queries().iter().find_map(|q| {
        let text = q.text.split_whitespace().collect::<Vec<_>>().join(" ");
        let (head, columns) = text.split_once('(')?;
        let words: Vec<String> = head.split_whitespace().map(clean).collect();
        let index_at =
            words.iter().position(|w| w == "index").filter(|_| words.first().is_some_and(|w| w == "create"))?;
        let on_at = words.iter().skip(index_at).position(|w| w == "on")? + index_at;
        let name = words.get(on_at - 1).filter(|_| on_at > index_at + 1)?;
        let object = words[on_at + 1..].iter().find(|w| *w != "only")?;
        let (in_schema, in_table) = object.rsplit_once('.').map_or((None, object.as_str()), |(s, t)| (Some(s), t));
        let first = clean(columns.split([',', ')']).next()?.split_whitespace().next()?);
        let same = in_table == table && in_schema.is_none_or(|s| s.rsplit('.').next() == Some(schema.as_str()));
        let kept =
            snapshot.fields().indexes.iter().any(|i| i.table.eq_ignore_ascii_case(&table) && clean(&i.name) == *name);
        (same && first == first_key && !kept).then(|| DroppedIndex {
            key: first_key.clone(),
            name: name.clone(),
            statement: text.chars().take(200).collect(),
            source: source.clone(),
            first_seen: q.first_seen.clone(),
        })
    })
}

/// A full scan of a large table that keeps few rows by a filter no index leads with, and what its finding concludes.
pub struct FilteredScan<'s> {
    catalog_rows: Option<f64>,
    between_scans: BetweenScans,
    create_sql: Option<culprit_model::AdviceSql>,
    index_cost: Option<IndexWriteCost>,
    engine_cost: Option<Message>,
    group: ScanGroup<'s, QueryStat>,
    impact: QueryImpact,
    severity: Severity,
    confidence: Confidence,
    /// The statements stopped (or ran once): told in the past.
    history: bool,
    /// A disabled index that would lead with the keys: the fix brings it back.
    disabled: Option<&'s IndexStat>,
    /// The foreign key whose columns the keys are.
    foreign_key: Option<&'s ForeignKey>,
    /// The table is no longer in the catalog: its plans speak for it.
    gone: bool,
    /// An index on the first key that the workload shows created, and the catalog doesn't hold now.
    dropped: Option<DroppedIndex>,
    /// The columns the scan's own index requests ask the index to carry, less those too large to.
    include: Vec<String>,
    large: Option<Message>,
}

pub fn declaration(id: culprit_model::CheckId) -> CheckDecl {
    let mut declaration = CheckDecl::new(id, Category::Indexes);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().index_usage_or_filtered);
    declaration.capabilities = &[Capability::QueryPlans];
    declaration.requires = &[
        culprit_check_kit::evidence::Requirement::Observed(has_index_catalog),
        culprit_check_kit::evidence::Requirement::Observed(has_plan_evidence),
    ];
    declaration.refine_role = Some(FindingRole::FilteredScan);
    declaration.index_advice = Some(IndexAdviceRole::Add);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
}

fn decision<'s>(s: FilteredScan<'s>) -> Decision<IndexCase<FilteredScan<'s>>> {
    let g = &s.group;
    let table_name = format!("{}.{}", g.schema, g.table);
    let key = culprit_check_kit::index_columns_subject_key(&table_name, &g.keys);
    let mut decision = IndexDecision::new(key, subject(SubjectKind::Table, &table_name));
    decision.facts.focuses_plan_view = true;
    decision.facts.workload_dependency = Some(WorkloadDependency::CurrentStatements);
    decision.facts.index_keys = g.keys.clone();
    decision.set_query_impact(s.impact.share, s.impact.per_day_ms);
    decision.severity = s.severity;
    decision.confidence = s.confidence;
    decision.tense = if s.history { Tense::Historical } else { Tense::Current };
    if s.gone {
        decision.actionability = Actionability::History;
        decision.facts.nothing_to_check = Some(NothingToCheck::Gone);
    }
    decision.facts.advice.running_totals_explained = s.between_scans.applies();
    decision.evidence.queries =
        g.queries.iter().map(|(q, node)| QueryRef { id: q.id.clone(), plan_node: Some(*node), note: None }).collect();
    decision.metrics.push(IndexMetric::said(key!("common.metric.share_of_db_time"), s.impact.share, Unit::Ratio));
    if let Some(per_day_ms) = s.impact.per_day_ms {
        decision.metrics.push(IndexMetric::said(key!("common.metric.db_time_per_day"), per_day_ms, Unit::Ms));
    }
    decision.metrics.push(IndexMetric::said(key!("check.filtered_scan.metric.size_basis"), g.rows, Unit::Rows));
    decision.metrics.push(IndexMetric::said(
        key!("check.filtered_scan.metric.queries"),
        g.queries.len() as f64,
        Unit::Count,
    ));
    if s.disabled.is_none() {
        decision.facts.fix_kind = s.create_sql.is_some().then_some(FixActionKind::CreateIndex);
    }
    decision.finish(s)
}

fn word_filtered_scan<'a>(s: &FilteredScan<'a>, host: &dyn Measurements<'a>) -> Words {
    let g = &s.group;
    let table_name = format!("{}.{}", g.schema, g.table);
    let key_text = format::list(&g.keys);
    let n = g.queries.len().to_string();
    let tense = if s.history { "past" } else { "present" };
    let mut words = Words {
        title: t!("check.filtered_scan.title", table = &g.table, tense = tense, keys = &key_text),
        ..Words::default()
    };
    let mut summary = vec![
        t!(
            "check.filtered_scan.summary.reads",
            tense = tense,
            n = &n,
            table = &table_name,
            predicate = g.predicate.trim()
        ),
        g.row_basis(s.catalog_rows),
        match s.disabled {
            Some(i) => t!("check.filtered_scan.summary.disabled", index = &i.name, keys = &key_text, tense = tense),
            None if s.gone => t!("check.filtered_scan.summary.gone_plans", n = &n, keys = &key_text),
            None => t!("check.filtered_scan.summary.no_index", keys = &key_text, tense = tense),
        },
        t!("check.filtered_scan.summary.share", n = &n, tense = tense, share = format::percent(s.impact.share)),
    ];
    if let Some(fk) = s.foreign_key {
        summary.push(t!("check.filtered_scan.summary.foreign_key", keys = &key_text, parent = &fk.ref_table));
    }
    if s.gone {
        summary.push(t!("check.filtered_scan.summary.gone", table = &table_name));
    }
    if let Some(d) = &s.dropped {
        let (dated, when) = match &d.first_seen {
            Some(at) => ("yes", format::when_phrase(at)),
            None => ("no", String::new()),
        };
        summary.push(if s.gone {
            t!(
                "check.filtered_scan.summary.dropped_with_table",
                key = &d.key,
                source = &d.source,
                statement = &d.statement,
                dated = dated,
                when = &when
            )
        } else {
            t!(
                "check.filtered_scan.summary.dropped",
                key = &d.key,
                source = &d.source,
                statement = &d.statement,
                dated = dated,
                when = &when,
                index = &d.name
            )
        });
    }
    words.summary = summary.join(" ");
    if let Some(large) = &s.large {
        words.caveats.push(large.render());
    }
    words.impact_label = format::database_time_share(s.impact.share);
    words.impact_label_key = key!("support.impact.share").into();
    words.fix = Some(match s.disabled {
        Some(index) => host.restore(index, &s.include),
        None if s.gone => {
            Fix { summary: t!("common.new_index.table_gone", table = &table_name), sql: None, cost: None }
        }
        None => Fix {
            summary: t!("check.filtered_scan.fix", keys = &key_text, n = &n),
            sql: s.create_sql.clone().map(Into::into),
            cost: match (s.index_cost.as_ref().map(IndexWriteCost::for_new_index), &s.engine_cost) {
                (Some(cost), Some(engine)) => Some([cost, engine.render()].join(" ")),
                (None, Some(engine)) => Some(engine.render()),
                (cost, None) => cost,
            },
        },
    });
    words.verify = if s.gone {
        vec![t!("check.filtered_scan.verify.gone", table = &table_name)]
    } else {
        vec![
            match s.disabled {
                Some(i) => t!("check.filtered_scan.verify.plan_index", n = &n, table = &g.table, index = &i.name),
                None => t!("check.filtered_scan.verify.plan_new", n = &n, table = &g.table),
            },
            // On running totals the share holds every run from before the index: What changed shows the runs since.
            match s.between_scans.verify(
                &t!("check.filtered_scan.verify.queries", n = &n),
                &t!("check.filtered_scan.verify.compare", n = &n),
            ) {
                Some(between) => [between, t!("check.filtered_scan.verify.counters")].join(" "),
                None => t!("check.filtered_scan.verify.rescan"),
            },
        ]
    };
    words
}

/// Whether a statement returns every row its filter keeps, so that rows returned measure the filter: a SELECT from one
/// table, without aggregates, GROUP BY, DISTINCT, TOP or FETCH, HAVING, a set operation or a subquery.
pub fn returns_every_kept_row(text: &str, grammar: &culprit_model::dialect::GrammarProfile) -> bool {
    const AGGREGATES: [&str; 14] = [
        "COUNT",
        "SUM",
        "AVG",
        "MIN",
        "MAX",
        "GROUP_CONCAT",
        "JSON_ARRAYAGG",
        "JSON_OBJECTAGG",
        "STD",
        "STDDEV",
        "STDDEV_POP",
        "STDDEV_SAMP",
        "VARIANCE",
        "BIT_OR",
    ];
    let plain = text.replace(['`', '"', '[', ']'], "").to_ascii_uppercase();
    let words: Vec<&str> =
        plain.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect();
    let calls = |name: &str| {
        plain.match_indices(name).any(|(at, _)| {
            let before = plain[..at].chars().next_back();
            let after = plain[at + name.len()..].trim_start();
            !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') && after.starts_with('(')
        })
    };
    words.first() == Some(&"SELECT")
        && words.iter().filter(|w| **w == "SELECT").count() == 1
        && !words.iter().any(|w| {
            matches!(*w, "GROUP" | "DISTINCT" | "TOP" | "FETCH" | "HAVING" | "UNION" | "INTERSECT" | "EXCEPT" | "JOIN")
        })
        && !AGGREGATES.iter().any(|a| calls(a))
        && culprit_model::sql::tables_in_for_grammar(text, grammar).len() == 1
}

/// Whether a statement whose engine reports rows examined and rows returned filtered down to a small share.
pub fn measured_keeps_few_in<P, C, V, W, T>(
    profile: &culprit_model::Profile,
    q: &culprit_model::workload::QueryStat<P, C, V, W, T>,
    table_rows: f64,
) -> Option<bool> {
    let grammar = profile.grammar();
    if profile.statement_metrics().reads != culprit_model::ReadUnit::RowsExamined
        || q.executions <= 0.0
        || !returns_every_kept_row(&q.text, grammar)
    {
        return None;
    }
    let examined = q.logical_reads.map(|r| r / q.executions).unwrap_or(0.0);
    let returned = q.rows.map(|r| r / q.executions)?;
    if culprit_model::sql::has_limit_for_grammar(&q.text, grammar) {
        return None;
    }
    (examined >= table_rows * 0.5).then_some(returned <= table_rows * culprit_model::plan::INDEX_KEEPS_AT_MOST)
}

pub fn relation_target_in(database: &str, name: &PlanRelationName) -> Option<(String, String)> {
    if name.catalog.as_ref().is_some_and(|catalog| catalog.as_str() != database) {
        return None;
    }
    Some((name.schema.as_ref()?.as_str().to_owned(), name.relation.as_str().to_owned()))
}

pub fn plan_target_in(
    database: &str,
    policy: &culprit_model::PlanProfile,
    node: &culprit_model::plan::PlanNode,
) -> Option<(String, String)> {
    relation_target_in(database, node.advice_relation(policy)?)
}

pub fn scan_rows_in(
    node: &culprit_model::plan::PlanNode,
    is_filtered_index: impl FnOnce(&str) -> bool,
    table_rows: impl FnOnce() -> Option<f64>,
) -> Option<f64> {
    if node.kind == culprit_model::plan::NodeKind::Seek {
        return node.rows_read.map(|read| read / node.runs());
    }
    let filtered = node.index.as_deref().is_some_and(|index| is_filtered_index(index.trim_matches(['[', ']', '"'])));
    if filtered {
        return node.rows_read.map(|read| read / node.runs());
    }
    node.table_rows.or_else(table_rows)
}

pub fn mark_measured_kept_plans<F: culprit_model::plan::NativePlanFacts, C, V, W, T>(
    queries: &mut [culprit_model::workload::QueryStat<culprit_model::plan::PlanWire<F>, C, V, W, T>],
    database: &str,
    profile: &culprit_model::Profile,
    scan_rows_for: impl Fn(&culprit_model::plan::PlanNode, &str, &str) -> Option<f64>,
) {
    if profile.statement_metrics().reads != culprit_model::ReadUnit::RowsExamined {
        return;
    }
    fn clear(node: &mut culprit_model::plan::PlanNode) {
        node.facts_mut().measured_kept_share = None;
        node.props.remove(culprit_model::plan::MEASURED_KEPT);
        node.children.iter_mut().for_each(clear);
    }
    for plan in queries.iter_mut().filter_map(|q| q.plan.as_mut()) {
        plan.edit_portable(|plan| {
            clear(&mut plan.root);
            Ok(())
        })
        .expect("clearing measured selectivity preserves the paired plan");
    }
    let mut marks: Vec<(usize, u32, f64)> = Vec::new();
    for (idx, q) in queries.iter().enumerate() {
        let Some(plan) = &q.plan else { continue };
        let scans: Vec<&culprit_model::plan::PlanNode> = plan
            .nodes()
            .into_iter()
            .filter(|n| n.kind == culprit_model::plan::NodeKind::Scan && n.names.relation.is_some())
            .collect();
        let [scan] = scans.as_slice() else { continue };
        if scan.act_rows.is_some() || scan.predicate.is_none() {
            continue;
        }
        let Some((schema, table)) = plan_target_in(database, profile.plan, scan) else { continue };
        let Some(rows) = scan_rows_for(scan, &schema, &table) else { continue };
        if measured_keeps_few_in(profile, q, rows).is_none() {
            continue;
        }
        let (Some(examined), Some(returned)) = (q.reads_per_execution(), q.rows_per_execution()) else { continue };
        marks.push((idx, scan.id, (returned / examined.max(1.0)).clamp(0.0, 1.0)));
    }
    for (idx, node, kept) in marks {
        let Some(plan) = queries[idx].plan.as_mut() else { continue };
        fn mark(n: &mut culprit_model::plan::PlanNode, id: u32, kept: f64) {
            if n.id == id {
                n.facts_mut().measured_kept_share = Some(kept);
                n.props.insert(culprit_model::plan::MEASURED_KEPT.into(), kept.to_string());
            }
            n.children.iter_mut().for_each(|c| mark(c, id, kept));
        }
        plan.edit_portable(|plan| {
            mark(&mut plan.root, node, kept);
            Ok(())
        })
        .expect("recording measured selectivity preserves the paired plan");
    }
}

pub fn filtered_scan_finding_id<Q>(
    id: &culprit_model::CheckId,
    group: &ScanGroup<'_, Q>,
) -> Option<culprit_model::FindingId> {
    let table = format!("{}.{}", group.schema, group.table);
    culprit_model::FindingId::new(id, &culprit_check_kit::index_columns_subject_key(&table, &group.keys)).ok()
}
