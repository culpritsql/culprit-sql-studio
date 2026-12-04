//! `EXPLAIN QUERY PLAN` as the shared plan tree. SQLite reports each step as a line of text under a parent:
//! `SCAN orders`, `SEARCH orders USING INDEX ix_orders_customer (customer_id=?)`, `USE TEMP B-TREE FOR ORDER BY`,
//! `AUTOMATIC COVERING INDEX ON t(x)`. Before 3.36 a table was `SCAN TABLE orders`. There are no rows, costs or
//! timings: what a step does is all the plan says.

use culprit_core::engines::ids;

use std::collections::{HashMap, HashSet};

use culprit_core::dialect::{
    GrammarProfile, catalog_identifier_parts_for_grammar, statement_identifier_prefix_for_grammar,
};
use culprit_core::plan_facts::PlanTemporaryTableUse;
use culprit_core::{
    Error, NodeKind, Plan, PlanJoinKind, PlanKind, PlanNode, PlanRelationName, PortablePlan, Result, SqlIdent, format,
    t,
};

/// Properties the plan insights read on a SQLite step.
pub const AUTOMATIC_INDEX: &str = "Automatic Index";
pub const TEMP_BTREE: &str = "Temp B-Tree";

/// Whether text is `EXPLAIN QUERY PLAN` output as the sqlite3 shell prints it: the tree under a `QUERY PLAN` line
/// (`|--SCAN orders`, `` `--USE TEMP B-TREE FOR ORDER BY ``), or the rows as `id|parent|notused|detail`.
pub fn is_text_plan(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty()).skip_while(|line| is_list_header(line));
    let Some(first) = lines.next() else { return false };
    if first == "QUERY PLAN" {
        // psql heads a PostgreSQL plan with the same line and a border under it; the shell goes straight to its steps.
        return lines.next().is_some_and(|l| l.starts_with("|--") || l.starts_with("`--"));
    }
    list_row(first).is_some()
}

/// A pasted plan: the shell's tree or its rows. The statement isn't in the text, so a table keeps the alias the
/// statement gave it.
pub fn parse_text_in(text: &str, policy: culprit_core::PlanPolicy) -> Result<Plan> {
    if policy.id() != ids::SQLITE {
        return Err(crate::source_engine_mismatch());
    }
    parse_text_at(text, true, policy)
}

pub(crate) fn parse_text_at(text: &str, positioned: bool, policy: culprit_core::PlanPolicy) -> Result<Plan> {
    let rows = text_rows(text, positioned)?;
    from_rows(None, &rows, policy.grammar())
}

pub(crate) fn require_text_depth(text: &str, positioned: bool) -> Result<()> {
    validate_rows(&text_rows(text, positioned)?).map(drop)
}

fn text_rows(text: &str, positioned: bool) -> Result<Vec<(i64, i64, String)>> {
    let lines: Vec<(usize, &str)> = text
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim_end()))
        .filter(|(_, line)| !line.trim().is_empty())
        .take(MAX_NODES + 2)
        .collect();
    let header = lines.first().map_or("", |(_, line)| line.trim());
    if lines.len() > MAX_NODES + usize::from(header == "QUERY PLAN" || is_list_header(header)) {
        return Err(too_many_steps());
    }
    let rows: Vec<(i64, i64, String)> = if header == "QUERY PLAN" {
        // Each level indents three columns ("|  " or "   ") before its "|--" or "`--".
        let mut parents: Vec<i64> = vec![0];
        let mut rows = Vec::new();
        for (index, &(number, line)) in lines[1..].iter().enumerate() {
            let Some(at) = line.find("|--").into_iter().chain(line.find("`--")).min() else {
                let message = if positioned {
                    culprit_core::message!("provider.sqlite.plan.not_a_step", line = number)
                } else {
                    culprit_core::message!("provider.sqlite.plan.invalid_step")
                };
                return Err(Error::invalid(message));
            };
            let depth = at / 3;
            if depth >= parents.len() {
                let message = if positioned {
                    culprit_core::message!("provider.sqlite.plan.skips_a_level", line = number)
                } else {
                    culprit_core::message!("provider.sqlite.plan.missing_parent_level")
                };
                return Err(Error::invalid(message));
            }
            let id = index as i64 + 1;
            parents.truncate(depth + 1);
            let parent = *parents.last().unwrap_or(&0);
            rows.push((id, parent, line[at + 3..].trim().to_string()));
            parents.push(id);
        }
        rows
    } else {
        lines
            .into_iter()
            .map(|(_, line)| line)
            .filter(|line| !is_list_header(line))
            .map(|line| list_row(line).ok_or_else(|| Error::invalid(t!("provider.sqlite.plan.not_a_row"))))
            .collect::<Result<_>>()?
    };
    if rows.is_empty() {
        return Err(Error::invalid(t!("provider.sqlite.plan.no_steps")));
    }
    Ok(rows)
}

fn is_list_header(line: &str) -> bool {
    line.replace(' ', "") == "id|parent|notused|detail"
}

/// A row of EXPLAIN QUERY PLAN in the shell's list mode, such as 2|0|0|SCAN orders.
fn list_row(line: &str) -> Option<(i64, i64, String)> {
    let mut parts = line.splitn(4, '|');
    let id = parts.next()?.trim().parse().ok()?;
    let parent = parts.next()?.trim().parse().ok()?;
    parts.next()?.trim().parse::<i64>().ok()?;
    let detail = parts.next()?.trim();
    (!detail.is_empty()).then(|| (id, parent, detail.to_string()))
}

pub fn plan_from_rows_for_grammar(
    statement: &str,
    rows: &[(i64, i64, String)],
    grammar: &GrammarProfile,
) -> Result<Plan> {
    from_rows(Some(statement), rows, grammar)
}

fn from_rows(statement: Option<&str>, rows: &[(i64, i64, String)], grammar: &GrammarProfile) -> Result<Plan> {
    let children_by_parent = validate_rows(rows)?;
    let raw = rows.iter().map(|(_, _, d)| d.as_str()).collect::<Vec<_>>().join("\n");
    let mut root = node(0, "QUERY PLAN", NodeKind::Other);
    root.children = children(0, rows, &children_by_parent, grammar);
    // SQLite names a table by the alias the statement gave it (`SCAN o`): put the table back, keep the alias.
    if let Some(statement) = statement {
        let aliases = culprit_core::sql::table_aliases_for_grammar(statement, grammar);
        resolve_aliases(&mut root, &aliases);
    }
    Plan::new(PortablePlan {
        facts: culprit_core::PlanFacts { estimated_cost_unavailable: true, ..Default::default() },
        view: None,
        engine: ids::SQLITE,
        kind: PlanKind::Estimated,
        statement: statement.map(str::to_string),
        total_cost: 0.0,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Default::default(),
        raw: Some(raw.into()),
        insights: None,
    })
}

fn resolve_aliases(n: &mut PlanNode, aliases: &[(String, String)]) {
    if let Some(object) = n.object.clone()
        && let Some((_, table)) = aliases.iter().find(|(alias, _)| alias.eq_ignore_ascii_case(&object))
    {
        n.facts_mut().table_alias = Some(object.clone());
        if let Some(built) = &mut n.facts_mut().automatic_index {
            built.table = table.clone();
        }
        // The SQL inspector supplies a display string for a qualified table. Its component boundaries
        // are not recoverable here, so only an unqualified alias target becomes a typed name.
        if n.names.relation.is_some() && n.names.alias.is_none() {
            n.names.alias = SqlIdent::new(object.as_str()).ok();
            let unique =
                aliases.iter().all(|(alias, candidate)| !alias.eq_ignore_ascii_case(&object) || candidate == table);
            n.names.relation =
                if unique && !table.contains('.') { SqlIdent::new(table.as_str()).ok().map(unqualified) } else { None };
        }
        n.props.insert("Alias".into(), object);
        n.object = Some(table.clone());
    }
    for child in &mut n.children {
        resolve_aliases(child, aliases);
    }
}

// Each step adds both an object and a children array to saved JSON. Leave room below serde_json's recursion limit
// for node facts and the enclosing report, as well as for recursively inspecting the tree on worker threads.
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 10_000;

fn validate_rows(rows: &[(i64, i64, String)]) -> Result<HashMap<i64, Vec<usize>>> {
    if rows.len() > MAX_NODES {
        return Err(too_many_steps());
    }
    let mut ids = HashSet::new();
    let mut parents: HashMap<i64, Vec<usize>> = HashMap::new();
    for (at, (id, parent, _)) in rows.iter().enumerate() {
        if *id <= 0 || u32::try_from(*id).is_err() || !ids.insert(*id) {
            return Err(Error::invalid(t!("provider.sqlite.plan.bad_ids")));
        }
        parents.entry(*parent).or_default().push(at);
    }
    if rows.iter().any(|(_, parent, _)| *parent != 0 && !ids.contains(parent)) {
        return Err(Error::invalid(t!("provider.sqlite.plan.missing_parent")));
    }
    let mut pending = vec![(0, 0)];
    let mut visited = 0;
    while let Some((parent, depth)) = pending.pop() {
        for &at in parents.get(&parent).into_iter().flatten() {
            if depth >= MAX_DEPTH {
                return Err(Error::invalid(t!(
                    "provider.sqlite.plan.too_deep",
                    depth = format::digits(MAX_DEPTH.to_string())
                )));
            }
            visited += 1;
            pending.push((rows[at].0, depth + 1));
        }
    }
    if visited != rows.len() {
        return Err(Error::invalid(t!("provider.sqlite.plan.cycle")));
    }
    Ok(parents)
}

/// A plan with more steps than Culprit reads.
fn too_many_steps() -> Error {
    Error::invalid(t!("provider.sqlite.plan.too_many_steps", steps = format::digits(MAX_NODES.to_string())))
}

fn children(
    parent: i64,
    rows: &[(i64, i64, String)],
    parents: &HashMap<i64, Vec<usize>>,
    grammar: &GrammarProfile,
) -> Vec<PlanNode> {
    parents
        .get(&parent)
        .into_iter()
        .flatten()
        .map(|&at| {
            let (id, _, detail) = &rows[at];
            let mut n = step(*id, detail, grammar);
            n.children = children(*id, rows, parents, grammar);
            n
        })
        .collect()
}

fn node(id: i64, op: &str, kind: NodeKind) -> PlanNode {
    PlanNode {
        names: Default::default(),
        facts: Default::default(),
        id: id.max(0) as u32,
        op: op.to_string(),
        kind,
        detail: None,
        object: None,
        index: None,
        seek_predicate: None,
        predicate: None,
        est_rows: 0.0,
        est_executions: 1.0,
        act_rows: None,
        act_executions: None,
        rows_read: None,
        table_rows: None,
        subtree_cost: 0.0,
        self_cost: 0.0,
        act_time_ms: None,
        runtime: None,
        warnings: Vec::new(),
        props: Default::default(),
        children: Vec::new(),
    }
}

/// One `EXPLAIN QUERY PLAN` line as a step.
fn step(id: i64, detail: &str, grammar: &GrammarProfile) -> PlanNode {
    let text = detail.trim();
    let upper = text.to_ascii_uppercase();
    let mut n = if let Some(rest) = strip_word(text, &upper, "SCAN") {
        let mut n = node(id, "Scan", NodeKind::Scan);
        access(&mut n, rest, grammar);
        n
    } else if let Some(rest) = strip_word(text, &upper, "SEARCH") {
        let mut n = node(id, "Search", NodeKind::Seek);
        access(&mut n, rest, grammar);
        n
    } else if upper.starts_with("USE TEMP B-TREE") {
        let mut n = node(id, "Temp B-Tree", NodeKind::Sort);
        let purpose = text["USE TEMP B-TREE".len()..].trim();
        n.props.insert(TEMP_BTREE.into(), purpose.to_string());
        n.facts_mut().temporary_table = Some(match purpose.to_ascii_uppercase().as_str() {
            "FOR ORDER BY" | "FOR RIGHT PART OF ORDER BY" => PlanTemporaryTableUse::Ordering,
            "FOR GROUP BY" => PlanTemporaryTableUse::Grouping,
            "FOR DISTINCT" => PlanTemporaryTableUse::DuplicateRemoval,
            _ => PlanTemporaryTableUse::Unknown,
        });
        n
    } else if let Some(rest) = strip_word(text, &upper, "BLOOM FILTER ON") {
        // `BLOOM FILTER ON i (product_id=?)`: a quick membership test before each probe of the table.
        let mut n = node(id, "Bloom Filter", NodeKind::Other);
        n.object = rest.split_whitespace().next().map(str::to_string);
        n.names.relation = identifier_prefix(rest, grammar)
            .filter(|(_, tail)| tail.trim_start().starts_with('('))
            .map(|(name, _)| unqualified(name));
        n
    } else if upper.starts_with("AUTOMATIC") {
        // SQLite built a throwaway index for this statement because none fits: `AUTOMATIC COVERING INDEX ON t(x)`.
        let mut n = node(id, "Automatic Index", NodeKind::Other);
        if let Some(at) = upper.find(" ON ") {
            let on = text[at + 4..].trim();
            n.object = on.split('(').next().map(|t| t.trim().to_string());
            n.names.relation = identifier_prefix(on, grammar)
                .filter(|(_, tail)| tail.trim_start().starts_with('('))
                .map(|(name, _)| unqualified(name));
            n.facts_mut().automatic_index = culprit_core::PlanAutomaticIndex::from_description(on);
            n.props.insert(AUTOMATIC_INDEX.into(), on.to_string());
        }
        n
    } else {
        node(id, &title(text), NodeKind::Other)
    };
    n.detail = Some(text.to_string());
    n
}

/// `rest` after a leading keyword (`SCAN`), past the `TABLE` older versions write.
fn strip_word<'a>(text: &'a str, upper: &str, word: &str) -> Option<&'a str> {
    let after = upper.strip_prefix(word)?;
    if !after.starts_with(' ') {
        return None;
    }
    let mut rest = text[word.len()..].trim_start();
    if rest.to_ascii_uppercase().starts_with("TABLE ") {
        rest = rest[6..].trim_start();
    }
    Some(rest)
}

/// `(customer_id=?) LEFT-JOIN` → what's inside the parentheses (`customer_id=?`) and what follows them (`LEFT-JOIN`,
/// a flag SQLite adds to the step of an outer join).
fn parenthesized(text: &str) -> (Option<String>, &str) {
    let Some(open) = text.find('(') else { return (None, text.trim()) };
    let mut depth = 0;
    for (at, ch) in text[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let close = open + at;
                    return (Some(text[open + 1..close].trim().to_string()), text[close + 1..].trim());
                }
            }
            _ => {}
        }
    }
    (Some(text[open + 1..].trim().to_string()), "")
}

/// `LEFT-JOIN` after a search: the step is the inner side of an outer join.
fn join_flag(n: &mut PlanNode, after: &str) {
    if let Some(kind) =
        after.split_whitespace().find_map(|w| w.to_ascii_uppercase().strip_suffix("-JOIN").map(str::to_string))
    {
        n.facts_mut().join_kind = match kind.as_str() {
            "LEFT" => Some(PlanJoinKind::Left),
            "RIGHT" => Some(PlanJoinKind::Right),
            _ => None,
        };
        n.props.insert("Join".into(), kind.to_ascii_lowercase());
    }
}

fn identifier_prefix<'a>(text: &'a str, grammar: &GrammarProfile) -> Option<(SqlIdent, &'a str)> {
    let token = statement_identifier_prefix_for_grammar(grammar, text)?;
    let mut parts = catalog_identifier_parts_for_grammar(grammar, token)?;
    let name = parts.pop()?.into_parts().0;
    (parts.is_empty()).then_some((SqlIdent::new(name).ok()?, &text[token.len()..]))
}

fn unqualified(relation: SqlIdent) -> PlanRelationName {
    PlanRelationName { catalog: None, schema: None, relation }
}

/// Recognize the native name and optional explicit alias before inspecting its access clause.
fn scan_names<'a>(n: &mut PlanNode, text: &'a str, grammar: &GrammarProfile) -> Option<&'a str> {
    let (relation, rest) = identifier_prefix(text, grammar)?;
    let rest = rest.trim_start();
    let (alias, rest) = if let Some(after_as) = strip_keyword(rest, "AS ") {
        let (alias, tail) = identifier_prefix(after_as.trim_start(), grammar)?;
        (Some(alias), tail.trim_start())
    } else {
        (None, rest)
    };
    if !rest.is_empty() && !rest.eq_ignore_ascii_case("LEFT-JOIN") && strip_keyword(rest, "USING ").is_none() {
        return None;
    }
    n.names.relation = Some(unqualified(relation));
    n.names.alias = alias;
    Some(rest)
}

fn strip_keyword<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    text.get(..keyword.len())?.eq_ignore_ascii_case(keyword).then(|| &text[keyword.len()..])
}

/// `orders USING INDEX ix (customer_id=?)` → the table, the index and what it searches by.
fn access(n: &mut PlanNode, rest: &str, grammar: &GrammarProfile) {
    let parsed = scan_names(n, rest, grammar);
    let upper = rest.to_ascii_uppercase();
    let (table, using) = match upper.find(" USING ") {
        Some(at) => (rest[..at].trim(), Some(rest[at + 7..].trim())),
        None => (rest.trim(), None),
    };
    // `orders AS o`: the table, not its alias.
    n.object = Some(
        n.names
            .relation
            .as_ref()
            .map_or_else(|| table.split_whitespace().next().unwrap_or(table), |name| name.relation.as_str())
            .to_string(),
    );
    let using = if let Some(tail) = parsed {
        if tail.eq_ignore_ascii_case("LEFT-JOIN") {
            join_flag(n, tail);
        }
        strip_keyword(tail, "USING ").map(str::trim_start)
    } else {
        using
    };
    let Some(using) = using else { return };
    let upper = using.to_ascii_uppercase();
    // `USING AUTOMATIC COVERING INDEX (product_id=?)`: SQLite built this index for the statement because none fits.
    if upper.starts_with("AUTOMATIC") {
        let (by, after) = parenthesized(using);
        join_flag(n, after);
        let columns: Vec<String> = by
            .as_deref()
            .unwrap_or("")
            .split(" AND ")
            .filter_map(|c| {
                let name: String = c.trim().chars().take_while(|ch| ch.is_alphanumeric() || *ch == '_').collect();
                (!name.is_empty()).then_some(name)
            })
            .collect();
        n.facts_mut().automatic_index = Some(culprit_core::PlanAutomaticIndex {
            table: n.object.clone().unwrap_or_default(),
            columns: columns.clone(),
        });
        n.index = Some("automatic index".into());
        n.props.insert(
            AUTOMATIC_INDEX.into(),
            format!("{}({})", n.object.clone().unwrap_or_default(), columns.join(", ")),
        );
        n.seek_predicate = by;
        return;
    }
    for prefix in ["COVERING INDEX ", "INDEX ", "INTEGER PRIMARY KEY", "PRIMARY KEY"] {
        if upper.starts_with(prefix) {
            let tail = using[prefix.len()..].trim();
            let mut display_name = tail.find('(').map_or(tail, |at| tail[..at].trim());
            let mut search = tail;
            if matches!(prefix, "COVERING INDEX " | "INDEX ")
                && let Some((name, suffix)) = identifier_prefix(tail, grammar)
                && (suffix.trim_start().starts_with('(') || suffix.trim().is_empty())
            {
                display_name = &tail[..tail.len() - suffix.len()];
                n.names.index = Some(name);
                search = suffix;
            }
            let (by, after) = parenthesized(search);
            join_flag(n, after);
            n.index = Some(if display_name.is_empty() {
                prefix.trim().to_ascii_lowercase()
            } else {
                display_name.to_string()
            });
            if upper.starts_with("COVERING") {
                n.props.insert("Covering".into(), "true".into());
            }
            n.seek_predicate = by;
            return;
        }
    }
}

fn title(text: &str) -> String {
    let words: Vec<&str> = text.split_whitespace().take(3).collect();
    let mut s = words.join(" ").to_ascii_lowercase();
    if let Some(first) = s.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_policy() -> culprit_core::PlanPolicy {
        culprit_portable_roster::builtin_roster().require(&ids::SQLITE).unwrap().plan_policy()
    }

    fn from_fixture_rows(statement: &str, rows: &[(i64, i64, String)]) -> Result<Plan> {
        plan_from_rows_for_grammar(statement, rows, fixture_policy().grammar())
    }

    #[test]
    fn native_access_keeps_quoted_names_and_temporary_purpose() {
        let plan = from_fixture_rows(
            "",
            &rows(&[
                (2, 0, r#"SEARCH "orders USING active" AS "q.1" USING INDEX "ix ""daily""(ts)" (created=?) LEFT-JOIN"#),
                (3, 0, "USE TEMP B-TREE FOR GROUP BY"),
                (4, 0, "SCAN name whose boundaries are not proved"),
            ]),
        )
        .unwrap();
        let scan = &plan.root.children[0];
        assert_eq!(scan.names.relation.as_ref().unwrap().relation.as_str(), "orders USING active");
        assert_eq!(scan.names.alias.as_ref().unwrap().as_str(), "q.1");
        assert_eq!(scan.names.index.as_ref().unwrap().as_str(), r#"ix "daily"(ts)"#);
        assert_eq!(scan.facts().join_kind, Some(PlanJoinKind::Left));
        assert_eq!(scan.seek_predicate.as_deref(), Some("created=?"));
        assert_eq!(plan.root.children[1].facts().temporary_table, Some(PlanTemporaryTableUse::Grouping));
        assert!(plan.root.children[2].names.relation.is_none());
        assert!(plan.native().is_none());
    }

    #[test]
    fn automatic_index_advice_uses_typed_keys_after_the_raw_description_is_removed() {
        let mut plan = from_fixture_rows(
            "SELECT * FROM orders o JOIN items i ON i.order_id = o.id",
            &rows(&[(1, 0, "SCAN o"), (2, 0, "SEARCH i USING AUTOMATIC COVERING INDEX (order_id=?)")]),
        )
        .unwrap();
        let expected = crate::insights::engine_built_indexes(&plan);
        assert_eq!(expected.len(), 1);
        assert_eq!(plan.root.children[1].facts().automatic_index.as_ref().unwrap().table, "items");
        assert_eq!(
            (expected[0].table.as_str(), expected[0].keys.as_slice()),
            ("items", ["order_id".to_string()].as_slice())
        );
        plan.edit_portable(|plan| {
            for node in &mut plan.root.children {
                node.props.clear();
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(crate::insights::engine_built_indexes(&plan), expected);
    }

    fn rows(lines: &[(i64, i64, &str)]) -> Vec<(i64, i64, String)> {
        lines.iter().map(|(i, p, d)| (*i, *p, d.to_string())).collect()
    }

    #[test]
    fn malformed_graphs_are_rejected_before_building_a_tree() {
        for text in [
            "0|0|0|SCAN items",
            "1|1|0|SCAN items",
            "1|2|0|SCAN a\n2|1|0|SCAN b",
            "1|0|0|SCAN a\n1|0|0|SCAN b",
            "1|9|0|SCAN items",
            "-1|0|0|SCAN items",
            "4294967296|0|0|SCAN items",
            "1|0|0|SCAN items\nmalformed row",
            "QUERY PLAN\n|--SCAN items\n         `--SCAN orders",
        ] {
            assert!(parse_text_in(text, fixture_policy()).is_err(), "{text}");
        }
        let deep: Vec<_> = (1..=MAX_DEPTH as i64 + 1).map(|id| (id, id - 1, "SCAN items".into())).collect();
        assert!(from_fixture_rows("", &deep).is_err());
        assert!(from_fixture_rows("", &deep[..MAX_DEPTH]).is_ok());
        let wide: Vec<_> = (1..=MAX_NODES as i64 + 1).map(|id| (id, 0, "SCAN items".into())).collect();
        assert!(from_fixture_rows("", &wide).is_err());
        assert_eq!(from_fixture_rows("", &wide[..MAX_NODES]).unwrap().root.children.len(), MAX_NODES);
    }

    #[test]
    fn deepest_accepted_plan_can_be_reopened_on_its_own() {
        // Unoptimized serde frames for every nested step of a whole report need 1–2 MiB on macOS and more on Windows,
        // past the 2 MiB a test thread gets there; the thread size is the test's, not the property under test.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rows: Vec<_> = (1..=MAX_DEPTH as i64).map(|id| (id, id - 1, "SCAN items".into())).collect();
                let plan = from_fixture_rows("SELECT * FROM items", &rows).unwrap();
                let json = serde_json::to_vec(&plan).unwrap();
                let reopened: Plan = serde_json::from_slice(&json).unwrap();
                assert_eq!(reopened.nodes().len(), plan.nodes().len());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn steps_become_the_shared_tree() {
        let plan = from_fixture_rows(
            "SELECT …",
            &rows(&[
                (2, 0, "SCAN orders"),
                (5, 0, "SEARCH customers USING INTEGER PRIMARY KEY (rowid=?)"),
                (9, 0, "SEARCH order_items USING INDEX ix_items_order (order_id=?)"),
                (14, 0, "USE TEMP B-TREE FOR ORDER BY"),
            ]),
        )
        .unwrap();
        let kids = &plan.root.children;
        assert_eq!(kids.len(), 4);
        assert_eq!((kids[0].kind, kids[0].object.as_deref()), (NodeKind::Scan, Some("orders")));
        assert_eq!((kids[1].kind, kids[1].index.as_deref()), (NodeKind::Seek, Some("integer primary key")));
        assert_eq!(kids[2].index.as_deref(), Some("ix_items_order"));
        assert_eq!(kids[2].seek_predicate.as_deref(), Some("order_id=?"));
        assert_eq!(kids[3].kind, NodeKind::Sort);
    }

    #[test]
    fn an_outer_join_flag_isnt_part_of_the_search() {
        let plan = from_fixture_rows(
            "SELECT …",
            &rows(&[
                (3, 0, "SCAN customers"),
                (7, 0, "SEARCH orders USING AUTOMATIC COVERING INDEX (customer_id=?) LEFT-JOIN"),
                (9, 0, "SEARCH items USING INDEX ix_items (order_id=? AND product_id>?) LEFT-JOIN"),
            ]),
        )
        .unwrap();
        let kids = &plan.root.children;
        assert_eq!(kids[1].seek_predicate.as_deref(), Some("customer_id=?"));
        assert_eq!(kids[1].props.get("Join").map(String::as_str), Some("left"));
        assert_eq!(kids[1].props.get(AUTOMATIC_INDEX).map(String::as_str), Some("orders(customer_id)"));
        assert_eq!(kids[2].seek_predicate.as_deref(), Some("order_id=? AND product_id>?"));
        assert_eq!(kids[2].index.as_deref(), Some("ix_items"));
    }

    #[test]
    fn the_shell_tree_and_list_rows_read_back() {
        let tree = "QUERY PLAN\n|--SCAN c\n`--CORRELATED SCALAR SUBQUERY 1\n   |--SEARCH o USING INDEX ix_orders_customer (customer_id=?)\n   `--USE TEMP B-TREE FOR ORDER BY\n";
        assert!(is_text_plan(tree));
        let plan = parse_text_in(tree, fixture_policy()).unwrap();
        let comparison = crate::plan_diff::fixture_diff(&plan, &plan);
        assert!(comparison.cost_a.is_none() && comparison.cost_b.is_none() && comparison.cost_ratio.is_none());
        let kids = &plan.root.children;
        assert_eq!(kids.len(), 2);
        assert_eq!((kids[0].kind, kids[0].object.as_deref()), (NodeKind::Scan, Some("c")));
        let sub = &kids[1].children;
        assert_eq!(sub.len(), 2, "{:?}", kids[1]);
        assert_eq!(sub[0].index.as_deref(), Some("ix_orders_customer"));
        assert_eq!(sub[1].kind, NodeKind::Sort);
        assert_eq!(plan.statement, None);
        let list = "2|0|0|SCAN orders\n14|0|0|USE TEMP B-TREE FOR ORDER BY";
        assert!(is_text_plan(list));
        assert_eq!(parse_text_in(list, fixture_policy()).unwrap().root.children.len(), 2);
        // SQL Server's SHOWPLAN_TEXT isn't SQLite's.
        assert!(!is_text_plan("  |--Clustered Index Scan(OBJECT:([db].[dbo].[t].[pk]))"));
    }

    #[test]
    fn older_wording_and_automatic_indexes() {
        let plan = from_fixture_rows(
            "SELECT …",
            &rows(&[(3, 0, "SCAN TABLE events AS e"), (7, 0, "AUTOMATIC COVERING INDEX ON visits(event_id)")]),
        )
        .unwrap();
        assert_eq!(plan.root.children[0].object.as_deref(), Some("events"));
        let auto = &plan.root.children[1];
        assert_eq!(auto.object.as_deref(), Some("visits"));
        assert_eq!(auto.props.get(AUTOMATIC_INDEX).map(String::as_str), Some("visits(event_id)"));
    }

    #[test]
    fn an_automatic_index_inside_a_search_is_found() {
        let plan = from_fixture_rows(
            "SELECT o.id FROM orders o JOIN order_items i ON i.product_id = o.customer_id",
            &rows(&[
                (2, 0, "SCAN o"),
                (4, 0, "BLOOM FILTER ON i (product_id=?)"),
                (7, 0, "SEARCH i USING AUTOMATIC COVERING INDEX (product_id=?)"),
            ]),
        )
        .unwrap();
        let bloom = &plan.root.children[1];
        assert_eq!((bloom.op.as_str(), bloom.object.as_deref()), ("Bloom Filter", Some("order_items")));
        let search = &plan.root.children[2];
        assert_eq!(search.object.as_deref(), Some("order_items"));
        assert_eq!(search.props.get(AUTOMATIC_INDEX).map(String::as_str), Some("i(product_id)"));
    }

    #[test]
    fn a_step_names_the_table_not_its_alias() {
        let plan = from_fixture_rows(
            "SELECT o.id FROM orders AS o JOIN customers c ON c.id = o.customer_id WHERE o.customer_id = 42",
            &rows(&[(2, 0, "SEARCH c USING INTEGER PRIMARY KEY (rowid=?)"), (5, 0, "SCAN o")]),
        )
        .unwrap();
        assert_eq!(plan.root.children[0].object.as_deref(), Some("customers"));
        assert_eq!(plan.root.children[1].object.as_deref(), Some("orders"));
        assert_eq!(plan.root.children[1].props.get("Alias").map(String::as_str), Some("o"));
    }

    #[test]
    fn nested_steps_keep_their_parent() {
        let plan = from_fixture_rows(
            "SELECT …",
            &rows(&[
                (2, 0, "SCAN a"),
                (4, 0, "CORRELATED SCALAR SUBQUERY 1"),
                (6, 4, "SEARCH b USING INDEX ix_b (a_id=?)"),
            ]),
        )
        .unwrap();
        assert_eq!(plan.root.children[1].children[0].object.as_deref(), Some("b"));
    }
}
