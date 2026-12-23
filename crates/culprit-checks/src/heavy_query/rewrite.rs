use super::*;
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};

/// Index rows are borrowed only when the plan supports a rewrite and the
/// catalog can establish which indexes are present.
pub struct RewriteCatalog<'a, Rows> {
    pub plan: &'static culprit_model::PlanProfile,
    pub database: &'a str,
    pub indexes: Rows,
    pub qualified: bool,
}

/// Where a plan narrows the rows a scan keeps: the nearest condition above the scan ([`narrowing_above`]).
#[derive(Clone, Copy)]
pub enum Narrowing<'a> {
    /// A condition that ORs comparisons on different tables ([`or_across_tables`]): an index on either table serves
    /// only its own side.
    OrAcrossTables(&'a str),
    /// A condition an index on the columns it compares can serve, where it applies to the scanned table.
    Condition(&'a str),
    /// No condition above the scan: a join or a limit.
    Unseen,
}

/// The nearest condition above the step with `id`: where the plan narrows what that step keeps.
pub(super) fn narrowing_above(plan: &Plan, id: u32) -> Narrowing<'_> {
    match ancestors(plan, id).into_iter().find_map(|n| n.predicate.as_deref()) {
        Some(condition) if or_across_tables(condition) => Narrowing::OrAcrossTables(condition),
        Some(condition) => Narrowing::Condition(condition),
        None => Narrowing::Unseen,
    }
}

/// Rewriting the statement changes both sides of the join. A mixed query
/// still counts as workload, but its application scan cannot authorize a
/// UNION rewrite involving an engine-owned relation.
pub(super) fn rewrite_nodes<'a>(input: PlanInput<'a>, text: &str, kind: StatementKind) -> Option<Vec<&'a PlanNode>> {
    let policy = input.policy();
    if !matches!(kind, StatementKind::Read | StatementKind::Aggregate) || policy.is_monitoring_text(text) {
        return None;
    }
    let nodes = input.wire().nodes();
    if nodes.iter().any(|node| node.kind == NodeKind::Modify || policy.is_system_node(node)) {
        return None;
    }
    Some(nodes)
}

impl<'a, Rows> RewriteCatalog<'a, Rows>
where
    Rows: Clone + Iterator<Item = SearchIndex<'a>>,
{
    /// Prefer the first unfiltered leading key. Fall back to the first partial
    /// index only when no complete index has that prefix.
    fn index_leading_with(&self, schema: &str, table: &str, column: &str) -> Option<SearchIndex<'a>> {
        let mut partial = None;
        for candidate in self.indexes.clone() {
            if candidate.index.is_disabled
                || !candidate.index.schema.eq_ignore_ascii_case(schema)
                || !candidate.index.table.eq_ignore_ascii_case(table)
                || !candidate.keys().next().is_some_and(|first| first.eq_ignore_ascii_case(column))
            {
                continue;
            }
            if candidate.index.filter.is_none() {
                return Some(candidate);
            }
            partial.get_or_insert(candidate);
        }
        partial
    }

    /// Advice for a scan that keeps most of its table while the statement returns far fewer rows: a condition later in the
    /// plan narrows them, so the index belongs to that condition, not to the scan's filter. An OR across two tables can use
    /// an index on neither; written as a UNION of two queries, each side can use one of its own: the one its table has, or
    /// one to add where the index rules allow it.
    pub(super) fn narrowed_later_fix(
        &self,
        plan: &Plan,
        table: &str,
        kept: f64,
        returned: f64,
        narrowing: Narrowing,
    ) -> Fix {
        advice(self.narrowed_later_message(plan, table, kept, returned, narrowing).render())
    }

    fn narrowed_later_message(
        &self,
        plan: &Plan,
        table: &str,
        kept: f64,
        returned: f64,
        narrowing: Narrowing,
    ) -> Message {
        // Rounded as the evidence rounds it: 2.5 rows a run are "about 2.5", not "about 3".
        let returned = if returned < 1.0 {
            message!("check.heavy_query.rewrite.returned_less")
        } else {
            // The noun agrees with the number shown: 1.02 rows a run show as "1 row".
            let shown = if returned < 100.0 { (returned * 10.0).round() / 10.0 } else { returned };
            message!("check.heavy_query.rewrite.returned_about", rows = MessageValue::Count(shown), count = shown)
        };
        let kept = MessageValue::Percent(kept);
        match narrowing {
            Narrowing::OrAcrossTables(condition) => {
                let opening = message!(
                    "check.heavy_query.rewrite.narrowed_or",
                    table = table,
                    kept = kept,
                    returned = returned,
                    condition = culprit_model::format::text_excerpt(condition, 140)
                );
                self.or_rewrite_message(plan, condition, opening)
            }
            Narrowing::Condition(condition) => message!(
                "check.heavy_query.rewrite.narrowed_condition",
                table = table,
                kept = kept,
                returned = returned,
                condition = culprit_model::format::text_excerpt(condition, 140)
            ),
            Narrowing::Unseen => {
                message!("check.heavy_query.rewrite.narrowed_unseen", table = table, kept = kept, returned = returned)
            }
        }
    }

    /// The advice for an OR across tables, after `opening`: the sentence that says where the plan reads and the OR.
    fn or_rewrite_message(&self, plan: &Plan, condition: &str, opening: Message) -> Message {
        let mut fix = vec![opening, message!("check.heavy_query.rewrite.evaluate")];
        if let Some(sides) = self.union_sides(plan, condition) {
            fix.push(message!("check.heavy_query.rewrite.coverage", sides = Message::sequence(sides, "; ")));
        }
        fix.push(message!("check.heavy_query.rewrite.review"));
        Message::paragraph(fix)
    }

    /// Existing index coverage for each branch. Returned rows after joins do not establish a branch's selectivity,
    /// so a rewrite must be evaluated before recommending any new index.
    fn union_sides(&self, plan: &Plan, condition: &str) -> Option<Vec<Message>> {
        if !self.qualified {
            return None;
        }
        let mut sides = Vec::new();
        for branch in or_branches(condition) {
            let mut tables = qualifiers(&unquoted(branch));
            tables.sort();
            tables.dedup();
            let [qualifier] = tables.as_slice() else { return None };
            let cols = predicate_columns(branch);
            let column = cols.equality.first().or(cols.range.first())?;
            let node = table_named(plan, qualifier)?;
            let (schema, table) = plan_target_in(self.database, self.plan, node)?;
            let qualified = format!("{schema}.{table}");
            sides.push(match self.index_leading_with(&schema, &table, column) {
                Some(candidate) => match candidate.index.filter.as_deref() {
                    Some(filter) => message!(
                        "check.heavy_query.rewrite.side_leads_partial",
                        index = candidate.index.name.as_str(),
                        table = &qualified,
                        column = column.as_str(),
                        filter = filter
                    ),
                    None => message!(
                        "check.heavy_query.rewrite.side_leads",
                        index = candidate.index.name.as_str(),
                        table = &qualified,
                        column = column.as_str()
                    ),
                },
                None => message!("check.heavy_query.rewrite.side_none", table = &qualified, column = column.as_str()),
            });
        }
        (sides.len() >= 2).then_some(sides)
    }

    pub fn statement_rewrite<P, C, V, W>(
        &self,
        query: &QueryStat<P, C, V, W>,
        plan: PlanInput<'_>,
    ) -> Option<PlanInsight> {
        self.late_filter_rewrite(query, plan, StatementKind::for_plan(&query.text, plan))
    }

    /// One rewrite observation shared by Findings, Plans and the advisor, independent of today's table size.
    pub fn late_filter_rewrite<P, C, V, W>(
        &self,
        query: &QueryStat<P, C, V, W>,
        input: PlanInput<'_>,
        kind: StatementKind,
    ) -> Option<PlanInsight> {
        let plan = input.wire();
        let returned = query.rows_handled_per_execution();
        let mut scans: Vec<_> = rewrite_nodes(input, &query.text, kind)?
            .into_iter()
            .filter(|n| n.kind == NodeKind::Scan && n.reads_table_whole() && n.object.is_some())
            .collect();
        scans.sort_by(|a, b| b.table_rows.unwrap_or(0.0).total_cmp(&a.table_rows.unwrap_or(0.0)));
        for node in scans {
            let Some(kept) = node.kept_share().filter(|k| *k > INDEX_KEEPS_AT_MOST) else { continue };
            let Some(condition) = ancestors(plan, node.id)
                .into_iter()
                .filter_map(|n| n.predicate.as_deref())
                .find(|p| or_across_tables(p))
            else {
                continue;
            };
            let table = node.object.as_deref()?;
            let fix = match returned {
                Some(returned) => {
                    self.narrowed_later_message(plan, table, kept, returned, Narrowing::OrAcrossTables(condition))
                }
                None => {
                    let opening = message!(
                        "check.heavy_query.rewrite.before_or",
                        table = table,
                        condition = culprit_model::format::text_excerpt(condition, 140)
                    );
                    self.or_rewrite_message(plan, condition, opening)
                }
            };
            return Some(PlanInsight {
                scan_context: Some(true),
                rule: PortablePlanRule::CrossTableOr.id(),
                area: culprit_plans::insights::InsightArea::Query,
                severity: Severity::Low,
                impact: 0.0,
                fixed_weight: true,
                nodes: vec![node.id],
                title: t!("check.heavy_query.rewrite.title"),
                detail: ReportText::from(message!("check.heavy_query.rewrite.detail", table = table)),
                fix: fix.into(),
                fix_sql: None,
                verify: ReportText::from(message!("check.heavy_query.rewrite.verify")),
                index_hint: None,
            });
        }
        None
    }
}

/// The branches of a condition's top-level OR, outer parentheses taken off: `((a.x = $1) OR (s.y = $2))` →
/// `(a.x = $1)`, `(s.y = $2)`. Quoted text is never split.
fn or_branches(condition: &str) -> Vec<&str> {
    let mut text = condition.trim();
    while text.starts_with('(') && text.ends_with(')') && closes_at_end(text) {
        text = text[1..text.len() - 1].trim();
    }
    let bytes = text.as_bytes();
    let word = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
    let (mut depth, mut quoted, mut start, mut at) = (0i32, false, 0, 0);
    let mut parts = Vec::new();
    while at < bytes.len() {
        match bytes[at] {
            b'\'' => quoted = !quoted,
            b'(' if !quoted => depth += 1,
            b')' if !quoted => depth -= 1,
            b'o' | b'O'
                if !quoted
                    && depth == 0
                    && bytes.get(at + 1).is_some_and(|c| c.eq_ignore_ascii_case(&b'r'))
                    && !word(at.checked_sub(1).and_then(|i| bytes.get(i)))
                    && !word(bytes.get(at + 2)) =>
            {
                parts.push(text[start..at].trim());
                at += 2;
                start = at;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    parts.push(text[start..].trim());
    parts
}

/// Whether the parenthesis opening `text` is the one its last character closes.
fn closes_at_end(text: &str) -> bool {
    let (mut depth, mut quoted) = (0i32, false);
    for (i, c) in text.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth -= 1;
                if depth == 0 {
                    return i == text.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

/// The step of a plan that reads the table a condition calls `name`: by its alias (PostgreSQL's), or by its name.
fn table_named<'a>(plan: &'a Plan, name: &str) -> Option<&'a PlanNode> {
    let mut matches = plan.nodes().into_iter().filter(|n| {
        let Some(relation) = n.names.relation.as_ref() else { return false };
        n.names.alias.as_ref().is_some_and(|alias| alias.as_str().eq_ignore_ascii_case(name))
            || relation.relation.as_str().eq_ignore_ascii_case(name)
    });
    let first = matches.next()?;
    matches.all(|node| node.names.relation == first.names.relation).then_some(first)
}

/// The steps above the one with `id`, nearest first.
fn ancestors(plan: &Plan, id: u32) -> Vec<&PlanNode> {
    fn path<'a>(n: &'a PlanNode, id: u32, out: &mut Vec<&'a PlanNode>) -> bool {
        if n.id == id {
            return true;
        }
        let found = n.children.iter().any(|c| path(c, id, out));
        if found {
            out.push(n);
        }
        found
    }
    let mut out = Vec::new();
    path(&plan.root, id, &mut out);
    out
}

/// Whether a condition ORs a comparison on one table's column with a comparison on another's (`a.owner_id = $1 OR
/// s.email = $2`): an index on either table serves only its own side, so the plan reads both in full.
pub fn or_across_tables(condition: &str) -> bool {
    let text = unquoted(condition);
    // Each OR as a word (`… $1) OR ((s.email …`), and the comparisons on either side of it: the last column before it
    // and the first after it.
    let bytes = text.as_bytes();
    let word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    (0..bytes.len().saturating_sub(1)).any(|at| {
        bytes[at] == b'o'
            && bytes[at + 1] == b'r'
            && (at == 0 || !word(&bytes[at - 1]))
            && bytes.get(at + 2).is_none_or(|c| !word(c))
            && matches!(
                (qualifiers(&text[..at]).pop(), qualifiers(&text[at + 2..]).into_iter().next()),
                (Some(a), Some(b)) if a != b
            )
    })
}

/// A condition lowercased, with its names unquoted and its quoted literals left out: `'black or white'` is a value, not
/// a condition.
fn unquoted(condition: &str) -> String {
    let mut text = String::new();
    let mut quoted = false;
    for c in condition.to_ascii_lowercase().chars() {
        match c {
            '\'' => quoted = !quoted,
            '`' | '[' | ']' | '"' => {}
            _ if !quoted => text.push(c),
            _ => {}
        }
    }
    text
}

/// The table each qualified column of [`unquoted`] text names, in order: `a.owner_id` → `a`,
/// `db.app.messages.tenant_id` → `messages`.
fn qualifiers(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@')))
        .filter_map(|word| {
            let (qualifier, column) = word.rsplit_once('.')?;
            let table = qualifier.rsplit('.').next()?;
            let starts = |s: &str| s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
            (starts(table) && starts(column)).then(|| table.to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refine::RefinePlan;
    use culprit_check_kit::test_support::{ScanFixture, step};

    /// An index on the scan's own filter helps while it keeps a tenth of the table. Past that only the later condition
    /// narrows the rows.
    #[test]
    fn a_rewrite_is_offered_only_where_an_index_on_the_scan_would_not_help() {
        let rewritten = |kept: f64| {
            let fixture = ScanFixture::healthy()
                .full_scan("orders", "orders", "state = 'open'", |query| {
                    let root = &mut query.plan.as_mut().unwrap().root;
                    let mut scan = std::mem::replace(root, step(NodeKind::Join, 1.0));
                    scan.id = 2;
                    (scan.est_rows, scan.table_rows) = (kept, Some(100_000.0));
                    root.predicate = Some("orders.total > 100 OR customers.name = 'Ada'".into());
                    root.children = vec![scan];
                })
                .admit();
            let query = &fixture.base().queries()[0];
            let input = query.plan.as_ref().unwrap().admitted_input(Some(fixture.plans())).unwrap();
            let indexes = std::iter::empty();
            let catalog = RewriteCatalog { plan: input.policy().plan, database: "orders", indexes, qualified: true };
            catalog.late_filter_rewrite(query, input, StatementKind::Read).is_some()
        };
        assert!(!rewritten(100_000.0 * INDEX_KEEPS_AT_MOST));
        assert!(rewritten(100_000.0 * INDEX_KEEPS_AT_MOST + 1.0));
    }

    #[test]
    fn an_or_across_tables_is_told_from_one_within_a_table() {
        assert!(or_across_tables("(((a.owner_id)::text = $1) OR ((s.email)::text = $2))"));
        assert!(or_across_tables(
            "[db].[app].[messages].[tenant_id]=[@par0] OR [db].[app].[conversations].[account_id]=[@par1]"
        ));
        assert!(!or_across_tables("((a.status = 1) OR (a.status = 2)) AND b.id = a.owner_id"));
        assert!(!or_across_tables("(s.label = 'black or white') AND (a.id = s.app_id)"));
        assert!(!or_across_tables("(a.deleted_at IS NULL)"));
    }
}
