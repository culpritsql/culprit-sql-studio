//! Decisions and wording for MySQL-specific index and temporary-work evidence.
use std::collections::HashMap;

use culprit_model::plan::{
    ContributionInput, INDEX_KEEPS_AT_MOST, InsightArea, InsightDraft, NodeKind, PlanContributions, PlanInsight,
    PlanNode, PortablePlan, SCAN_ROWS, subtree_share,
};
use culprit_model::sql::{clean_identifier, split_top_level_and as top_level_and};
use culprit_model::{PlanPolicy, PlanRuleId, PlanTemporaryTableUse, Result, Severity, format, t};

use super::OwnerFacts;

const MANY_ROWS: f64 = SCAN_ROWS;

pub(super) static CONTRIBUTIONS: PlanContributions<OwnerFacts> =
    PlanContributions { compare_runtime_inputs: None, insights, view: |_, _, _| Ok(()) };

enum MysqlPlanRule {
    JoinBuffer,
    TemporarySort,
    IndexIgnored,
}

impl MysqlPlanRule {
    fn id(self) -> PlanRuleId {
        PlanRuleId::from_static(match self {
            Self::JoinBuffer => "join-buffer",
            Self::TemporarySort => "temp-table-sort",
            Self::IndexIgnored => "index-ignored",
        })
    }
}

fn insights(input: ContributionInput<'_>, _: Option<&OwnerFacts>, out: &mut Vec<PlanInsight>) -> Result<()> {
    let cx = Context::new(input);
    for draft in join_buffer(&cx).into_iter().chain(temp_table_sort(&cx)).chain(index_ignored(&cx)) {
        if out.iter().any(|existing| existing.rule == draft.rule && existing.nodes.first() == draft.nodes.first())
            || cx.only_system_objects(&draft.nodes)
        {
            continue;
        }
        out.push(draft.finish(cx.plan, cx.policy));
    }
    Ok(())
}

struct Context<'a> {
    plan: &'a PortablePlan,
    policy: &'static PlanPolicy,
    nodes: Vec<&'a PlanNode>,
    parents: HashMap<u32, &'a PlanNode>,
}

impl<'a> Context<'a> {
    fn new(input: ContributionInput<'a>) -> Self {
        let nodes = input.plan.nodes();
        let parents = nodes.iter().flat_map(|node| node.children.iter().map(|child| (child.id, *node))).collect();
        Self { plan: input.plan, policy: input.policy, nodes, parents }
    }

    fn share(&self, node: &PlanNode) -> f64 {
        self.plan.cost_share(node)
    }

    fn subtree(&self, node: &PlanNode) -> f64 {
        subtree_share(self.plan, node)
    }

    fn parent(&self, node: &PlanNode) -> Option<&'a PlanNode> {
        self.parents.get(&node.id).copied()
    }

    fn ancestors(&self, node: &PlanNode) -> impl Iterator<Item = &'a PlanNode> + '_ {
        std::iter::successors(self.parent(node), |parent| self.parent(parent)).take(self.nodes.len())
    }

    fn only_system_objects(&self, nodes: &[u32]) -> bool {
        let mut objects = self
            .nodes
            .iter()
            .filter(|node| nodes.contains(&node.id))
            .flat_map(|node| {
                let mut involved = Vec::new();
                if node.object.is_some() {
                    involved.push(*node);
                } else {
                    node.walk(&mut involved);
                }
                involved.into_iter().filter_map(|node| node.object.as_deref())
            })
            .peekable();
        objects.peek().is_some()
            && objects.all(|object| {
                let parts: Vec<_> = object.split('.').map(clean_identifier).collect();
                let candidates =
                    [parts.len().checked_sub(2).and_then(|i| parts.get(i)), (parts.len() >= 3).then(|| &parts[0])];
                candidates
                    .into_iter()
                    .flatten()
                    .any(|part| self.policy.system_databases().iter().any(|system| part.eq_ignore_ascii_case(system)))
            })
    }
}

fn what(node: &PlanNode) -> String {
    node.object.clone().unwrap_or_else(|| node.op.clone())
}

fn rows_read(n: &PlanNode) -> f64 {
    n.rows_read_total().unwrap_or_else(|| rows_out(n))
}

fn rows_out(n: &PlanNode) -> f64 {
    n.act_rows.unwrap_or_else(|| n.est_rows_total())
}

fn conditions(n: &PlanNode) -> String {
    [n.seek_predicate.as_deref(), n.predicate.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" AND ")
}

fn known(yes: bool) -> &'static str {
    if yes { "true" } else { "false" }
}

fn qualified_with(dialect: &dyn culprit_model::dialect::Dialect, table: &str) -> String {
    let parts: Vec<String> = table.split('.').map(clean_identifier).collect();
    dialect.qualified(&parts.iter().map(String::as_str).collect::<Vec<_>>())
}

fn table_leaf_label(node: &PlanNode, grammar: &culprit_model::GrammarProfile) -> String {
    node.names.relation.as_ref().map_or_else(
        || table_leaf(&what(node)),
        |rel| culprit_model::plan::format_plan_ident_for_grammar(rel.relation.as_str(), grammar),
    )
}

fn table_leaf_raw(node: &PlanNode) -> String {
    node.names
        .relation
        .as_ref()
        .map_or_else(|| table_leaf(&what(node)), |rel| rel.relation.as_str().to_owned())
}

fn table_leaf(table: &str) -> String {
    clean_identifier(table.rsplit('.').next().unwrap_or(table))
}

fn index_sql_for(
    dialect: &dyn culprit_model::dialect::Dialect,
    table_dialect: &dyn culprit_model::dialect::Dialect,
    preserve_name_case: bool,
    table: &str,
    keys: &[String],
    include: &[String],
) -> Option<String> {
    if keys.is_empty() {
        return None;
    }
    // Named as the findings name the same index (`support::index_name` in culprit-checks), so a plan's insight and the
    // finding about it never spell one index two ways: `IX_`, the table and the keys, lower case where the engine folds
    // names.
    let name: String = std::iter::once(format!("IX_{}", table_leaf(table)))
        .chain(keys.iter().map(|k| k.replace(' ', "")))
        .collect::<Vec<_>>()
        .join("_")
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_')
        .take(60)
        .collect();
    let name = if preserve_name_case { name } else { name.to_ascii_lowercase() };
    let target = qualified_with(dialect, table);
    table_dialect.create_index(&culprit_model::dialect::NewIndex {
        target: &target,
        unique: false,
        name: &name,
        keys,
        include,
        filter: None,
        online: culprit_model::dialect::Online::Unknown,
    })
}

fn join_buffer(cx: &Context<'_>) -> Vec<InsightDraft> {
    let policy = cx.policy;
    let mut out = Vec::new();
    for n in cx
        .nodes
        .iter()
        .filter(|n| n.facts().join_buffer.is_some() && (n.predicate.is_some() || n.seek_predicate.is_some()))
    {
        let table = what(n);
        let how = n.facts().join_buffer.clone().unwrap_or_default();
        // One read of a small table into the buffer costs too little for an index to be worth having. Batched Key
        // Access buffers the rows joined so far and looks each one up through an index: no full read to speak of.
        if rows_read(n) < MANY_ROWS || how.contains("Batched Key Access") {
            continue;
        }
        let cond = n.predicate.clone().unwrap_or_default();
        let own = table_leaf_raw(n).to_ascii_lowercase();
        let alias = n.facts().table_alias.as_ref().map(|a| a.to_ascii_lowercase());
        // Columns of this table in the join condition: `t`.`col` where t is this table's name or alias.
        let cols: Vec<String> = cond
            .split(" and ")
            .flat_map(|part| {
                part.split(['=', '<', '>'])
                    .map(str::trim)
                    .filter(|side| {
                        let l = side.to_ascii_lowercase();
                        l.contains(&format!("{own}`."))
                            || l.contains(&format!("{own}."))
                            || alias
                                .as_ref()
                                .is_some_and(|a| l.contains(&format!("{a}`.")) || l.contains(&format!("{a}.")))
                    })
                    .map(table_leaf)
                    .collect::<Vec<_>>()
            })
            .collect();
        let impact = cx.share(n).max(cx.subtree(n) * 0.5);
        let mut d = InsightDraft::new(MysqlPlanRule::JoinBuffer.id(), InsightArea::Index, impact, vec![n.id]);
        let leaf = table_leaf_label(n, policy.grammar());
        let (named, columns) = (known(!cols.is_empty()), format::list(&cols));
        let read = rows_read(n);
        // MySQL listed indexes it could use on this table, yet joins through the buffer: it judged a full read
        // cheaper, or those indexes serve another condition. Either way the plan doesn't show an index is missing.
        match (!n.facts().possible_index_names.is_empty()).then(|| {
            n.facts()
                .possible_index_names
                .iter()
                .map(|name| culprit_model::plan::format_plan_ident_for_grammar(name, policy.grammar()))
                .collect::<Vec<_>>()
                .join(", ")
        }) {
            Some(keys) => {
                d.title = t!("insight.join_buffer.title_possible", table = &leaf, how = &how);
                d.detail = t!(
                    "insight.join_buffer.detail_possible",
                    keys = &keys,
                    table = &leaf,
                    n = read,
                    rows = format::count(read)
                );
                d.fix = t!(
                    "insight.join_buffer.fix_possible",
                    keys = &keys,
                    named = named,
                    columns = &columns,
                    table = &leaf
                );
                d.fix_sql = n
                    .object
                    .as_ref()
                    .and_then(|t| policy.dialect().refresh_statistics(&qualified_with(policy.dialect(), t)));
            }
            None => {
                // An index pays for a join when the rows to match are few next to the table: one lookup each against
                // one full read. With as many to match as a tenth of what it reads, the hash join is the better plan.
                let before = cx.parent(n).and_then(|p| {
                    let at = p.children.iter().position(|c| c.id == n.id)?;
                    (at > 0).then(|| rows_out(&p.children[at - 1]))
                });
                if before.is_some_and(|outer| outer * 10.0 >= rows_read(n)) {
                    continue;
                }
                d.title = t!("insight.join_buffer.title", table = &leaf, how = &how);
                d.detail = t!("insight.join_buffer.detail", table = &leaf, n = read, rows = format::count(read));
                d.fix = t!("insight.join_buffer.fix", table = &leaf, named = named, columns = &columns);
                d.fix_sql = index_sql_for(
                    policy.dialect(),
                    policy.dialect(),
                    policy.preserves_generated_index_name_case(),
                    &table,
                    &cols,
                    &[],
                );
            }
        }
        d.verify = t!("insight.join_buffer.verify", table = &leaf);
        out.push(d);
    }
    out
}

enum Mechanism {
    Grouping,
    DuplicateRemoval,
    Ordering,
    AggregateOrdering,
    MaterializedSorting,
    UnknownSortedResult,
}

struct TemporaryWork<'a> {
    node: &'a PlanNode,
    sorting: Option<&'a PlanNode>,
    mechanism: Mechanism,
    rows: f64,
}

fn temp_table_sort(cx: &Context<'_>) -> Vec<InsightDraft> {
    cx.nodes.iter().filter_map(|node| decide(cx, node)).map(|case| render(cx, case)).collect()
}

fn decide<'a>(cx: &Context<'a>, node: &'a PlanNode) -> Option<TemporaryWork<'a>> {
    let temporary = node.facts().temporary_table?;
    let rows = node.children.iter().map(rows_out).fold(0.0, f64::max).max(rows_out(node));
    if rows < MANY_ROWS {
        return None;
    }
    let sorting = if node.facts().filesort == Some(true) {
        Some(node)
    } else {
        cx.parent(node).filter(|parent| parent.facts().filesort == Some(true))
    };
    let mechanism = match temporary {
        PlanTemporaryTableUse::Grouping => Mechanism::Grouping,
        PlanTemporaryTableUse::DuplicateRemoval => Mechanism::DuplicateRemoval,
        PlanTemporaryTableUse::Ordering => {
            // One explanation covers a directly connected temporary-result/sort chain. A different query block
            // farther below cannot establish grouping, ordered input or the reason for this ordering step.
            if node.children.iter().any(|child| child.facts().temporary_table.is_some()) || sorting.is_none() {
                return None;
            }
            if node.children.iter().any(|child| child.kind == NodeKind::Aggregate) {
                Mechanism::AggregateOrdering
            } else {
                Mechanism::Ordering
            }
        }
        PlanTemporaryTableUse::Materialization => {
            sorting?;
            Mechanism::MaterializedSorting
        }
        PlanTemporaryTableUse::Unknown => {
            sorting?;
            Mechanism::UnknownSortedResult
        }
    };
    Some(TemporaryWork { node, sorting, mechanism, rows })
}

fn render(cx: &Context<'_>, case: TemporaryWork<'_>) -> InsightDraft {
    let mut nodes = vec![case.node.id];
    let mut impact = cx.share(case.node);
    if let Some(sorting) = case.sorting.filter(|sorting| sorting.id != case.node.id) {
        nodes.push(sorting.id);
        impact += cx.share(sorting);
    }
    let area = match case.mechanism {
        Mechanism::Grouping | Mechanism::DuplicateRemoval => InsightArea::Index,
        _ => InsightArea::Query,
    };
    let mut draft = InsightDraft::new(MysqlPlanRule::TemporarySort.id(), area, impact.min(1.0), nodes);
    // A native strategy identifies intermediate work. Its presence does not prove harmful disk I/O or latency.
    draft.cap = Severity::Low;
    let count = format::count(case.rows);
    let (title, detail, fix) = match case.mechanism {
        Mechanism::Grouping => (
            if case.sorting.is_some() {
                t!("insight.temp_table_sort.group.title_sorted", n = case.rows, count = &count)
            } else {
                t!("insight.temp_table_sort.group.title", n = case.rows, count = &count)
            },
            t!("insight.temp_table_sort.group.detail"),
            t!("insight.temp_table_sort.group.fix"),
        ),
        Mechanism::DuplicateRemoval => (
            if case.sorting.is_some() {
                t!("insight.temp_table_sort.duplicates.title_sorted", n = case.rows, count = &count)
            } else {
                t!("insight.temp_table_sort.duplicates.title", n = case.rows, count = &count)
            },
            t!("insight.temp_table_sort.duplicates.detail"),
            t!("insight.temp_table_sort.duplicates.fix"),
        ),
        Mechanism::Ordering => (
            t!("insight.temp_table_sort.order.title", n = case.rows, count = &count),
            t!("insight.temp_table_sort.order.detail"),
            t!("insight.temp_table_sort.order.fix"),
        ),
        Mechanism::AggregateOrdering => (
            t!("insight.temp_table_sort.groups.title"),
            t!("insight.temp_table_sort.groups.detail"),
            t!("insight.temp_table_sort.groups.fix"),
        ),
        Mechanism::MaterializedSorting => (
            t!("insight.temp_table_sort.materialization.title", n = case.rows, count = &count),
            t!("insight.temp_table_sort.materialization.detail"),
            t!("insight.temp_table_sort.materialization.fix"),
        ),
        Mechanism::UnknownSortedResult => (
            t!("insight.temp_table_sort.temporary.title", n = case.rows, count = &count),
            t!("insight.temp_table_sort.temporary.detail"),
            t!("insight.temp_table_sort.temporary.fix"),
        ),
    };
    draft.title = title;
    let mut explanation = vec![detail];
    if case.sorting.is_some() {
        explanation.push(t!("insight.temp_table_sort.sort.detail"));
    }
    explanation.push(t!("insight.temp_table_sort.qualification"));
    draft.detail = explanation.join(" ");
    draft.fix = fix;
    draft.verify = t!("insight.temp_table_sort.verify");
    draft
}

fn index_ignored(cx: &Context<'_>) -> Vec<InsightDraft> {
    let mut out = Vec::new();
    for n in cx.nodes.iter().filter(|n| n.op == "Table scan" && index_could_pay(cx, n)) {
        let keys = possible_keys_for_filter(cx, n);
        if keys.is_empty() {
            continue;
        }
        let kept = filter_keeps(cx, n).unwrap_or(1.0);
        let mut d =
            InsightDraft::new(MysqlPlanRule::IndexIgnored.id(), InsightArea::Statistics, cx.share(n), vec![n.id]);
        d.cap = Severity::Medium;
        let keys_rendered = keys
            .iter()
            .map(|name| culprit_model::plan::format_plan_ident_for_grammar(name, cx.policy.grammar()))
            .collect::<Vec<_>>()
            .join(", ");
        d.title = t!(
            "insight.index_ignored.title",
            keys = keys_rendered,
            table = table_leaf_label(n, cx.policy.grammar())
        );
        let (kept, rows, indexes) = (format::percent(kept), format::count(rows_read(n)), keys.len());
        d.detail = if n.act_rows.is_some() {
            t!("insight.index_ignored.detail_kept", kept = kept, rows = rows, indexes = indexes)
        } else {
            t!("insight.index_ignored.detail_expected", kept = kept, rows = rows, indexes = indexes)
        };
        d.fix = t!("insight.index_ignored.fix");
        d.fix_sql = n
            .object
            .as_ref()
            .and_then(|t| cx.policy.dialect().refresh_statistics(&qualified_with(cx.policy.dialect(), t)));
        d.verify = t!("insight.index_ignored.verify");
        out.push(d);
    }
    out
}

fn filter_keeps(cx: &Context<'_>, n: &PlanNode) -> Option<f64> {
    if let (Some(read), Some(filter)) = (n.act_rows, cx.parent(n).filter(|p| p.op == "Filter"))
        && n.rows_read.is_none()
    {
        let kept = filter.act_rows?;
        return (read > 0.0).then(|| (kept / read).min(1.0));
    }
    n.kept_share()
}

fn index_could_pay(cx: &Context<'_>, n: &PlanNode) -> bool {
    n.kind == NodeKind::Scan
        && !n.facts().storage.as_ref().is_some_and(|s| s.eq_ignore_ascii_case("ColumnStore"))
        && n.facts().join_buffer.is_none()
        && rows_read(n) >= MANY_ROWS
        && !conditions(n).to_ascii_lowercase().contains("probe(")
        && filter_keeps(cx, n).is_some_and(|k| k <= INDEX_KEEPS_AT_MOST)
}

fn possible_keys_for_filter(cx: &Context<'_>, n: &PlanNode) -> Vec<String> {
    let facts = n.facts();
    let keys = facts.possible_index_names.clone();
    if !cx.ancestors(n).any(|p| p.kind == NodeKind::Join) {
        return keys;
    }
    let columns: Vec<String> =
        n.predicate.as_deref().map(filter_columns).unwrap_or_default().iter().map(|c| c.to_ascii_lowercase()).collect();
    if let Some(described) = &facts.possible_index_columns {
        let leading: HashMap<&str, String> = described
            .iter()
            .map(|i| (i.name.as_str(), i.columns.first().map_or(String::new(), |c| c.to_ascii_lowercase())))
            .collect();
        return keys
            .into_iter()
            .filter(|k| leading.get(k.as_str()).is_some_and(|lead| columns.iter().any(|c| c == lead)))
            .collect();
    }
    keys.into_iter()
        .filter(|k| {
            let name = k.to_ascii_lowercase();
            columns.iter().any(|c| {
                name.match_indices(c.as_str()).any(|(at, _)| {
                    let before = name[..at].chars().last();
                    let after = name[at + c.len()..].chars().next();
                    before.is_none_or(|b| !b.is_ascii_alphanumeric())
                        && after.is_none_or(|a| !a.is_ascii_alphanumeric())
                })
            })
        })
        .collect()
}

fn filter_columns(text: &str) -> Vec<String> {
    let mut equality = Vec::new();
    let mut other = Vec::new();
    for part in top_level_and(text) {
        let lower = part.to_ascii_lowercase();
        let ids = identifiers(part);
        let Some(first) = ids.first() else { continue };
        let is_eq = lower.contains('=') && !lower.contains(">=") && !lower.contains("<=") && !lower.contains("<>")
            || lower.contains(" in (");
        let list = if is_eq { &mut equality } else { &mut other };
        if !list.iter().any(|c: &String| c.eq_ignore_ascii_case(first)) {
            list.push(first.clone());
        }
    }
    let mut cols = equality;
    for c in other {
        if !cols.iter().any(|x| x.eq_ignore_ascii_case(&c)) {
            cols.push(c);
        }
    }
    cols.truncate(4);
    cols
}

const NOT_COLUMNS: &[&str] = &[
    "and",
    "or",
    "not",
    "is",
    "null",
    "true",
    "false",
    "like",
    "in",
    "any",
    "all",
    "between",
    "as",
    "text",
    "date",
    "integer",
    "bigint",
    "numeric",
    "timestamp",
    "timestamptz",
    "varchar",
    "nvarchar",
    "char",
    "bpchar",
    "interval",
    "subplan",
    "hashed",
    "exists",
    "case",
    "when",
    "then",
    "else",
    "end",
    "col1",
    "double",
    "decimal",
    "int",
    "cast",
    "convert_implicit",
    "convert",
    "scalar_operator",
    "getdate",
    "now",
    "current_date",
    "current_timestamp",
    "day",
    "month",
    "year",
    "hour",
    "minute",
    "second",
    "week",
    "quarter",
    "escape",
    "collate",
    // Type names a CONVERT or CAST writes beside its operand.
    "datetime",
    "datetime2",
    "datetimeoffset",
    "smalldatetime",
    "time",
    "money",
    "smallmoney",
    "float",
    "real",
    "bit",
    "smallint",
    "tinyint",
    "uniqueidentifier",
    "binary",
    "varbinary",
    "nchar",
    "ntext",
    "xml",
    "signed",
    "unsigned",
    "json",
    "jsonb",
    "boolean",
    "bool",
    "uuid",
    "bytea",
    "character",
    "varying",
    "precision",
    "const",
];

fn identifiers(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if c == '[' || c == '`' || c == '"' || c.is_ascii_alphabetic() || c == '_' {
            // A dotted name: [a].[b].[c], `a`.`b`, a.b.c, "a"."b"
            let start = i;
            loop {
                match chars.get(i) {
                    Some('[') => {
                        while i < chars.len() && chars[i] != ']' {
                            i += 1;
                        }
                        i += 1;
                    }
                    Some('`') | Some('"') => {
                        let q = chars[i];
                        i += 1;
                        while i < chars.len() && chars[i] != q {
                            i += 1;
                        }
                        i += 1;
                    }
                    Some(ch) if ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '$' || *ch == '#' => {
                        while i < chars.len()
                            && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '$' | '#'))
                        {
                            i += 1;
                        }
                    }
                    _ => break,
                }
                if chars.get(i) == Some(&'.') && chars.get(i + 1).is_some_and(|n| *n != ' ') {
                    i += 1;
                    continue;
                }
                break;
            }
            let token: String = chars[start..i.min(chars.len())].iter().collect();
            let leaf = table_leaf(&token);
            let previous = chars[..start].iter().rev().find(|c| !c.is_whitespace()).copied();
            let next = chars[i.min(chars.len())..].iter().find(|c| !c.is_whitespace()).copied();
            let is_type = previous == Some(':');
            let is_function = next == Some('(') && !token.starts_with('[') && !token.starts_with('`');
            let is_literal_prefix = chars.get(i) == Some(&'\'');
            let lower = leaf.to_ascii_lowercase();
            if !leaf.is_empty()
                && !leaf.starts_with('@')
                && !leaf.starts_with('$')
                && !is_type
                && !is_function
                && !is_literal_prefix
                && !NOT_COLUMNS.contains(&lower.as_str())
                && !leaf.chars().all(|c| c.is_ascii_digit())
                && !out.iter().any(|o| o.eq_ignore_ascii_case(&leaf))
            {
                out.push(leaf);
            }
            continue;
        }
        i += 1;
    }
    out
}
