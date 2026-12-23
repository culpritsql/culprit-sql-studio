//! `EXPLAIN QUERY PLAN` as the shared plan tree. SQLite reports each step as a line of text under a parent:
//! `SCAN orders`, `SEARCH orders USING INDEX ix_orders_customer (customer_id=?)`, `USE TEMP B-TREE FOR ORDER BY`,
//! `AUTOMATIC COVERING INDEX ON t(x)`. Before 3.36 a table was `SCAN TABLE orders`. There are no rows, costs or
//! timings: what a step does is all the plan says.

use std::collections::{HashMap, HashSet};

use culprit_model::dialect::{
    GrammarProfile, catalog_identifier_parts_for_grammar, statement_identifier_prefix_for_grammar,
};
use culprit_model::plan::{
    NodeKind, PlanAutomaticIndex, PlanFacts, PlanKind, PlanNode, PortablePlan, is_valid_decoded_plan_ident,
};
use culprit_model::sql::{StatementRelation, StatementTableRefs, statement_table_refs_for_grammar};
use culprit_model::{PlanJoinKind, PlanRelationName, PlanTemporaryTableUse, Result, SqlIdent};

use super::shape::{text_rows, validate_rows};

/// Properties that accompany the typed facts on a SQLite step.
pub const AUTOMATIC_INDEX: &str = "Automatic Index";
pub const TEMP_BTREE: &str = "Temp B-Tree";

pub fn parse_text_in(text: &str, policy: culprit_model::PlanPolicy) -> Result<PortablePlan> {
    if policy.id() != crate::ID {
        return Err(culprit_model::Error::invalid(culprit_model::t!("engine.plans.source_engine_mismatch")));
    }
    parse_text_at(text, true, policy.grammar())
}

pub(super) fn parse_text_at(text: &str, positioned: bool, grammar: &GrammarProfile) -> Result<PortablePlan> {
    let rows = text_rows(text, positioned)?;
    from_rows(None, &rows, grammar)
}

pub fn plan_from_rows_for_grammar(
    statement: &str,
    rows: &[(i64, i64, String)],
    grammar: &GrammarProfile,
) -> Result<PortablePlan> {
    from_rows(Some(statement), rows, grammar)
}

fn from_rows(statement: Option<&str>, rows: &[(i64, i64, String)], grammar: &GrammarProfile) -> Result<PortablePlan> {
    let children_by_parent = validate_rows(rows)?;
    let raw = rows.iter().map(|(_, _, d)| d.as_str()).collect::<Vec<_>>().join("\n");
    let refs =
        statement.filter(|sql| !sql.trim().is_empty()).and_then(|sql| statement_table_refs_for_grammar(sql, grammar));
    let known = refs.as_ref().map(known_statement_names).unwrap_or_default();
    let mut root = node(0, "QUERY PLAN", NodeKind::Other);
    root.children = children(0, rows, &children_by_parent, grammar, &known);
    let temporary = temporary_relations(rows, grammar, &known);
    // SQLite names a table by its alias (`SCAN o`), bare leaf (`SCAN orders`), or unquoted `schema.table`
    // (`SCAN aux.orders`). Restore proven table/schema identities from the statement while leaving
    // ambiguous aliases, structural collisions, and CTEs unlinked.
    if let Some(refs) = &refs {
        let empty = HashSet::new();
        resolve_statement_relations(&mut root, refs, temporary.as_ref().unwrap_or(&empty));
    }
    bind_automatic_indexes(&mut root, temporary.as_ref());
    Ok(PortablePlan {
        facts: PlanFacts { estimated_cost_unavailable: true, ..Default::default() },
        view: None,
        engine: crate::ID,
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

fn resolve_statement_relations(n: &mut PlanNode, refs: &StatementTableRefs, temporary: &HashSet<String>) {
    let ctes: HashSet<String> = refs.ctes.iter().map(|cte| cte.to_ascii_lowercase()).collect();
    resolve_node_relation(n, refs, &ctes, temporary);
}

fn resolve_node_relation(
    n: &mut PlanNode,
    refs: &StatementTableRefs,
    ctes: &HashSet<String>,
    temporary: &HashSet<String>,
) {
    if let Some(current) = n.names.relation.as_ref() {
        let spoken = current.relation.as_str().to_owned();
        let explicit_schema = current.schema.as_ref().map(|s| s.as_str().to_owned());
        let is_temp_step = explicit_schema.is_none() && temporary.contains(&spoken.to_ascii_lowercase());
        if !is_temp_step {
            if let Some(step_schema) = explicit_schema {
                let explicit_alias = n.names.alias.as_ref().map(|alias| alias.as_str().to_owned());
                let matched: Vec<_> = refs
                    .tables
                    .iter()
                    .filter(|entry| {
                        let alias_ok = match explicit_alias.as_deref() {
                            Some(exp) => entry.alias.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(exp)),
                            None => entry.alias.is_none(),
                        };
                        alias_ok
                            && entry.target.as_ref().is_some_and(|t| {
                                t.schema.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(&step_schema))
                                    && t.relation.eq_ignore_ascii_case(&spoken)
                            })
                    })
                    .collect();
                if !matched.is_empty() {
                    let resolved = unanimous_relation(&matched, ctes);
                    if let Some(rel) = &resolved {
                        n.object = Some(rel.relation.as_str().to_owned());
                    }
                    n.names.relation = resolved;
                }
            } else if let Some(explicit_alias) = n.names.alias.as_ref().map(|alias| alias.as_str().to_owned()) {
                let matched: Vec<_> = refs
                    .tables
                    .iter()
                    .filter(|entry| entry.alias.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(&explicit_alias)))
                    .collect();
                if !matched.is_empty() {
                    n.names.relation = unanimous_relation(&matched, ctes)
                        .filter(|rel| rel.relation.as_str().eq_ignore_ascii_case(&spoken));
                }
            } else {
                let aliased: Vec<_> = refs
                    .tables
                    .iter()
                    .filter(|entry| entry.alias.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(&spoken)))
                    .collect();
                let unaliased: Vec<_> = refs
                    .tables
                    .iter()
                    .filter(|entry| {
                        entry.alias.is_none()
                            && entry.target.as_ref().is_some_and(|t| t.relation.eq_ignore_ascii_case(&spoken))
                    })
                    .collect();
                let bare_cte = ctes.contains(&spoken.to_ascii_lowercase());
                if !aliased.is_empty() || !unaliased.is_empty() || bare_cte {
                    let pure_alias = !aliased.is_empty() && unaliased.is_empty() && !bare_cte;
                    if pure_alias {
                        n.facts_mut().table_alias = Some(spoken.clone());
                        n.names.alias = SqlIdent::new(spoken.as_str()).ok();
                        n.props.insert("Alias".into(), spoken.clone());
                    }
                    let all: Vec<_> = aliased.into_iter().chain(unaliased).collect();
                    if bare_cte || all.is_empty() {
                        n.names.relation = None;
                    } else {
                        let resolved = unanimous_relation(&all, ctes);
                        if pure_alias && let Some(rel) = &resolved {
                            n.object = Some(rel.relation.as_str().to_owned());
                        }
                        n.names.relation = resolved;
                    }
                }
            }
        }
    }
    for child in &mut n.children {
        resolve_node_relation(child, refs, ctes, temporary);
    }
}

fn unanimous_relation(
    entries: &[&culprit_model::sql::StatementTableRef],
    ctes: &HashSet<String>,
) -> Option<PlanRelationName> {
    let mut targets = Vec::with_capacity(entries.len());
    for entry in entries {
        let target: &StatementRelation = entry.target.as_ref()?;
        // SQLite has no 3-part catalog.schema.table syntax, and an unqualified CTE is not a catalog table.
        if target.catalog.is_some() || (target.schema.is_none() && ctes.contains(&target.relation.to_ascii_lowercase()))
        {
            return None;
        }
        targets.push(target);
    }
    let first = *targets.first()?;
    let first_schema_fold = first.schema.as_deref().map(str::to_ascii_lowercase);
    let first_rel_fold = first.relation.to_ascii_lowercase();
    if !targets.iter().all(|t| {
        t.schema.as_deref().map(str::to_ascii_lowercase) == first_schema_fold
            && t.relation.to_ascii_lowercase() == first_rel_fold
    }) {
        return None;
    }
    let relation_str =
        if targets.iter().all(|t| t.relation == first.relation) { first.relation.clone() } else { first_rel_fold };
    let schema = match &first.schema {
        Some(first_schema) => {
            let schema_str = if targets.iter().all(|t| t.schema.as_deref() == Some(first_schema.as_str())) {
                first_schema.clone()
            } else {
                first_schema.to_ascii_lowercase()
            };
            is_valid_decoded_plan_ident(&schema_str).then(|| SqlIdent::new(schema_str).ok()).flatten()?.into()
        }
        None => None,
    };
    let relation = is_valid_decoded_plan_ident(&relation_str).then(|| SqlIdent::new(relation_str).ok()).flatten()?;
    Some(PlanRelationName { catalog: None, schema, relation })
}

#[derive(Clone, Copy, Debug)]
enum KnownStepKind<'a> {
    Single(&'a str),
    Qualified { schema: &'a str, relation: &'a str },
}

struct KnownStepName<'a> {
    printed: String,
    kind: KnownStepKind<'a>,
}

fn known_statement_names<'a>(refs: &'a StatementTableRefs) -> Vec<KnownStepName<'a>> {
    let mut out = Vec::new();
    let push_single = |out: &mut Vec<KnownStepName<'a>>, ident: &'a str| {
        if is_valid_decoded_plan_ident(ident) {
            out.push(KnownStepName { printed: ident.to_owned(), kind: KnownStepKind::Single(ident) });
        }
    };
    for cte in &refs.ctes {
        push_single(&mut out, cte);
    }
    for entry in &refs.tables {
        if let Some(alias) = entry.alias.as_deref() {
            push_single(&mut out, alias);
        }
        if let Some(target) = entry.target.as_ref()
            && target.catalog.is_none()
        {
            push_single(&mut out, &target.relation);
            if let Some(schema) = target.schema.as_deref()
                && is_valid_decoded_plan_ident(schema)
                && is_valid_decoded_plan_ident(&target.relation)
            {
                out.push(KnownStepName {
                    printed: format!("{schema}.{}", target.relation),
                    kind: KnownStepKind::Qualified { schema, relation: &target.relation },
                });
            }
        }
    }
    out
}

/// Only the native description distinguishes materialized and coroutine results
/// from physical tables. Record that distinction before discarding the text.
fn temporary_relations(
    rows: &[(i64, i64, String)],
    grammar: &GrammarProfile,
    known: &[KnownStepName<'_>],
) -> Option<HashSet<String>> {
    let mut temporary = HashSet::new();
    for (_, _, detail) in rows {
        let text = detail.trim();
        let Some(rest) = strip_keyword(text, "MATERIALIZE ").or_else(|| strip_keyword(text, "CO-ROUTINE ")) else {
            continue;
        };
        let rest = rest.trim_start();
        if rest.starts_with('(') {
            // Generated subquery labels cannot be parsed as catalog identifiers.
            continue;
        }
        let (name, tail) = single_identifier_or_known_prefix(rest, grammar, known, |tail| tail.is_empty())?;
        if !tail.trim().is_empty() {
            return None;
        }
        temporary.insert(name.as_str().to_ascii_lowercase());
    }
    Some(temporary)
}

fn bind_automatic_indexes(root: &mut PlanNode, temporary: Option<&HashSet<String>>) {
    let Some(temporary) = temporary else { return };
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if let Some(index) = &mut node.facts.automatic_index
            && let Some(relation) = &node.names.relation
        {
            let name = relation.relation.as_str().to_ascii_lowercase();
            index.on_catalog_table =
                Some(!name.starts_with("sqlite_") && !(relation.schema.is_none() && temporary.contains(&name)));
        }
        pending.extend(&mut node.children);
    }
}

fn children(
    parent: i64,
    rows: &[(i64, i64, String)],
    parents: &HashMap<i64, Vec<usize>>,
    grammar: &GrammarProfile,
    known: &[KnownStepName<'_>],
) -> Vec<PlanNode> {
    parents
        .get(&parent)
        .into_iter()
        .flatten()
        .map(|&at| {
            let (id, _, detail) = &rows[at];
            let mut n = step(*id, detail, grammar, known);
            n.children = children(*id, rows, parents, grammar, known);
            n
        })
        .collect()
}

fn node(id: i64, op: &str, kind: NodeKind) -> PlanNode {
    let mut node = PlanNode {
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
    };
    node.set_stated_rows(None);
    node
}

/// One `EXPLAIN QUERY PLAN` line as a step.
fn step(id: i64, detail: &str, grammar: &GrammarProfile, known: &[KnownStepName<'_>]) -> PlanNode {
    let text = detail.trim();
    let upper = text.to_ascii_uppercase();
    let mut n = if let Some(rest) = strip_word(text, &upper, "SCAN") {
        let mut n = node(id, "Scan", NodeKind::Scan);
        access(&mut n, rest, grammar, known);
        n
    } else if let Some(rest) = strip_word(text, &upper, "SEARCH") {
        let mut n = node(id, "Search", NodeKind::Seek);
        access(&mut n, rest, grammar, known);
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
        n.names.relation =
            relation_or_known_prefix(rest, grammar, known, |tail| tail.starts_with('(')).map(|(rel, _)| rel);
        n.object = n.names.relation.as_ref().map(|r| r.relation.as_str().to_string());
        n
    } else if upper.starts_with("AUTOMATIC") {
        // SQLite built a throwaway index for this statement because none fits: `AUTOMATIC COVERING INDEX ON t(x)`.
        let mut n = node(id, "Automatic Index", NodeKind::Other);
        if let Some(at) = upper.find(" ON ") {
            let on = text[at + 4..].trim();
            if let Some((rel, tail)) = relation_or_known_prefix(on, grammar, known, |tail| tail.starts_with('(')) {
                n.object = Some(rel.relation.as_str().to_owned());
                n.names.relation = Some(rel);
                let (columns, _) = parenthesized(tail);
                n.facts_mut().automatic_index = Some(automatic_index(columns.as_deref(), ",", grammar));
            }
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
    (parts.is_empty() && culprit_model::plan::is_valid_decoded_plan_ident(&name))
        .then_some((SqlIdent::new(name).ok()?, &text[token.len()..]))
}

fn unqualified(relation: SqlIdent) -> PlanRelationName {
    PlanRelationName { catalog: None, schema: None, relation }
}

/// Match a single identifier prefix or a unique single-component name already decoded from `statement`.
fn single_identifier_or_known_prefix<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
    known: &[KnownStepName<'_>],
    valid_trimmed_tail: impl Fn(&str) -> bool,
) -> Option<(SqlIdent, &'a str)> {
    if let Some((ident, tail)) = identifier_prefix(text, grammar)
        && valid_trimmed_tail(tail.trim_start())
    {
        return Some((ident, tail));
    }
    let mut matched: Option<usize> = None;
    for candidate in known {
        let KnownStepKind::Single(single) = candidate.kind else { continue };
        if text.get(..single.len()).is_some_and(|prefix| prefix.eq_ignore_ascii_case(single)) {
            let tail = &text[single.len()..];
            if (tail.is_empty() || tail.starts_with(char::is_whitespace) || tail.starts_with('('))
                && valid_trimmed_tail(tail.trim_start())
            {
                if matched.is_some_and(|prev| prev != single.len()) {
                    return None;
                }
                matched = Some(single.len());
            }
        }
    }
    let len = matched?;
    let raw = &text[..len];
    is_valid_decoded_plan_ident(raw).then(|| SqlIdent::new(raw).ok()).flatten().map(|id| (id, &text[len..]))
}

/// Match a regular/quoted relation prefix or, when SQLite printed an unquoted dotted identifier or
/// `schema.table` in `EXPLAIN QUERY PLAN`, a structurally unique relation/alias corroborated by `statement`.
fn relation_or_known_prefix<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
    known: &[KnownStepName<'_>],
    valid_trimmed_tail: impl Fn(&str) -> bool,
) -> Option<(PlanRelationName, &'a str)> {
    if let Some((ident, tail)) = identifier_prefix(text, grammar)
        && valid_trimmed_tail(tail.trim_start())
    {
        return Some((unqualified(ident), tail));
    }
    let mut matched_len: Option<usize> = None;
    let mut matched_key: Option<(Option<String>, String)> = None;
    let mut matched_kind: Option<KnownStepKind<'_>> = None;
    for candidate in known {
        let len = candidate.printed.len();
        if !text.get(..len).is_some_and(|prefix| prefix.eq_ignore_ascii_case(&candidate.printed)) {
            continue;
        }
        let tail = &text[len..];
        if !(tail.is_empty() || tail.starts_with(char::is_whitespace) || tail.starts_with('('))
            || !valid_trimmed_tail(tail.trim_start())
        {
            continue;
        }
        let key = match candidate.kind {
            KnownStepKind::Single(rel) => (None, rel.to_ascii_lowercase()),
            KnownStepKind::Qualified { schema, relation } => {
                (Some(schema.to_ascii_lowercase()), relation.to_ascii_lowercase())
            }
        };
        if matched_len.is_some_and(|prev| prev != len) || matched_key.as_ref().is_some_and(|prev| prev != &key) {
            return None;
        }
        matched_len = Some(len);
        matched_key = Some(key);
        matched_kind = Some(candidate.kind);
    }
    let len = matched_len?;
    let rel = match matched_kind? {
        KnownStepKind::Single(_) => {
            let raw = &text[..len];
            is_valid_decoded_plan_ident(raw).then(|| SqlIdent::new(raw).ok()).flatten().map(unqualified)?
        }
        KnownStepKind::Qualified { schema, relation } => {
            let schema_id = is_valid_decoded_plan_ident(schema).then(|| SqlIdent::new(schema).ok()).flatten()?;
            let rel_id = is_valid_decoded_plan_ident(relation).then(|| SqlIdent::new(relation).ok()).flatten()?;
            PlanRelationName { catalog: None, schema: Some(schema_id), relation: rel_id }
        }
    };
    Some((rel, &text[len..]))
}

fn valid_scan_tail(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("LEFT-JOIN")
        || strip_keyword(trimmed, "AS ").is_some()
        || strip_keyword(trimmed, "USING ").is_some()
}

fn valid_after_alias_tail(trimmed: &str) -> bool {
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("LEFT-JOIN") || strip_keyword(trimmed, "USING ").is_some()
}

/// Recognize the native name and optional explicit alias before inspecting its access clause.
fn scan_names<'a>(
    n: &mut PlanNode,
    text: &'a str,
    grammar: &GrammarProfile,
    known: &[KnownStepName<'_>],
) -> Option<&'a str> {
    let (relation, rest) = relation_or_known_prefix(text, grammar, known, valid_scan_tail)?;
    let rest = rest.trim_start();
    let (alias, rest) = if let Some(after_as) = strip_keyword(rest, "AS ") {
        let (alias, tail) =
            single_identifier_or_known_prefix(after_as.trim_start(), grammar, known, valid_after_alias_tail)?;
        (Some(alias), tail.trim_start())
    } else {
        (None, rest)
    };
    if !valid_after_alias_tail(rest) {
        return None;
    }
    n.names.relation = Some(relation);
    n.names.alias = alias;
    Some(rest)
}

fn strip_keyword<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    text.get(..keyword.len())?.eq_ignore_ascii_case(keyword).then(|| &text[keyword.len()..])
}

/// Read complete, decoded key names. A partially understood key must not
/// become a recommendation to create an index on just the recognized prefix.
fn automatic_index(columns: Option<&str>, separator: &str, grammar: &GrammarProfile) -> PlanAutomaticIndex {
    let mut keys = Vec::new();
    let mut rest = columns.unwrap_or_default().trim();
    while !rest.is_empty() {
        let Some((name, tail)) = identifier_prefix(rest, grammar) else {
            keys.clear();
            break;
        };
        keys.push(name.into());
        let tail = tail.trim_start();
        rest = tail.strip_prefix("=?").unwrap_or(tail).trim_start();
        if rest.is_empty() {
            break;
        }
        if let Some(next) = strip_keyword(rest, separator).map(str::trim_start).filter(|next| !next.is_empty()) {
            rest = next;
        } else {
            keys.clear();
            break;
        }
    }
    PlanAutomaticIndex { on_catalog_table: Some(false), columns: keys }
}

/// `orders USING INDEX ix (customer_id=?)` → the table, the index and what it searches by.
fn access(n: &mut PlanNode, rest: &str, grammar: &GrammarProfile, known: &[KnownStepName<'_>]) {
    let parsed = scan_names(n, rest, grammar, known);
    // Only populate `n.object` from the validated Class-2 `names.relation`; never fall back to raw
    // whitespace-splitting unvalidated text.
    n.object = n.names.relation.as_ref().map(|name| name.relation.as_str().to_string());
    let Some(tail) = parsed else { return };
    if tail.eq_ignore_ascii_case("LEFT-JOIN") {
        join_flag(n, tail);
    }
    let Some(using) = strip_keyword(tail, "USING ").map(str::trim_start) else { return };
    let upper = using.to_ascii_uppercase();
    // `USING AUTOMATIC COVERING INDEX (product_id=?)`: SQLite built this index for the statement because none fits.
    if upper.starts_with("AUTOMATIC") {
        let (by, after) = parenthesized(using);
        join_flag(n, after);
        let built = automatic_index(by.as_deref(), "AND ", grammar);
        n.index = Some("automatic index".into());
        n.props.insert(
            AUTOMATIC_INDEX.into(),
            format!("{}({})", n.object.clone().unwrap_or_default(), built.columns.join(", ")),
        );
        n.facts_mut().automatic_index = Some(built);
        n.seek_predicate = by;
        return;
    }
    for prefix in ["COVERING INDEX ", "INDEX ", "INTEGER PRIMARY KEY", "PRIMARY KEY"] {
        if upper.starts_with(prefix) {
            let tail = using[prefix.len()..].trim();
            if matches!(prefix, "COVERING INDEX " | "INDEX ") {
                if let Some((name, suffix)) = identifier_prefix(tail, grammar) {
                    let suffix_trimmed = suffix.trim_start();
                    if suffix_trimmed.starts_with('(')
                        || suffix_trimmed.is_empty()
                        || suffix_trimmed.eq_ignore_ascii_case("LEFT-JOIN")
                    {
                        let display_name = &tail[..tail.len() - suffix.len()];
                        n.names.index = Some(name);
                        n.index = Some(display_name.to_string());
                        let (by, after) = parenthesized(suffix);
                        join_flag(n, after);
                        if upper.starts_with("COVERING") {
                            n.props.insert("Covering".into(), "true".into());
                        }
                        n.seek_predicate = by;
                    }
                }
                return;
            }
            let (by, after) = parenthesized(tail);
            join_flag(n, after);
            n.index = Some(prefix.trim().to_ascii_lowercase());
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

    use crate::PLAN_POLICY;
    use crate::plan::shape::{MAX_DEPTH, MAX_NODES, is_text_plan};
    use culprit_model::plan::{NoNativePlanFacts, PlanWire};

    fn parse_text(text: &str) -> Result<PortablePlan> {
        parse_text_at(text, true, PLAN_POLICY.grammar())
    }

    fn from_fixture_rows(statement: &str, rows: &[(i64, i64, String)]) -> Result<PortablePlan> {
        plan_from_rows_for_grammar(statement, rows, PLAN_POLICY.grammar())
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
    }

    #[test]
    fn automatic_indexes_on_intermediate_rows_never_authorize_persistent_advice_after_sharing() {
        let mut plan = from_fixture_rows(
            "",
            &rows(&[
                (1, 0, "MATERIALIZE recent"),
                (2, 1, "SCAN transactions"),
                (3, 0, "SEARCH recent USING AUTOMATIC COVERING INDEX (tag=?)"),
                (4, 0, "CO-ROUTINE report"),
                (5, 4, "SCAN events"),
                (6, 0, "SEARCH report USING AUTOMATIC COVERING INDEX (owner=?)"),
                (7, 0, "SEARCH orders USING AUTOMATIC COVERING INDEX (region=?)"),
            ]),
        )
        .unwrap();
        let actionable = |plan: &PortablePlan| {
            plan.nodes().into_iter().filter(|n| n.automatic_index_target().is_some()).map(|n| n.id).collect::<Vec<_>>()
        };
        assert_eq!(actionable(&plan), [7]);
        plan.raw = None;
        for node in &mut plan.root.children {
            node.detail = None;
            node.object = None;
            node.props.clear();
        }
        let shared: PortablePlan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
        assert_eq!(actionable(&shared), [7]);
        let observed: Vec<_> = shared
            .nodes()
            .into_iter()
            .filter_map(|n| {
                let built = n.facts().automatic_index.as_ref()?;
                Some((n.id, built.on_catalog_table, built.columns[0].as_str()))
            })
            .collect();
        assert_eq!(observed, [(3, Some(false), "tag"), (6, Some(false), "owner"), (7, Some(true), "region")]);
    }

    #[test]
    fn automatic_index_advice_uses_typed_keys_after_the_raw_description_is_removed() {
        let mut plan = from_fixture_rows(
            "SELECT * FROM orders o JOIN items i ON i.order_id = o.id",
            &rows(&[(1, 0, "SCAN o"), (2, 0, "SEARCH i USING AUTOMATIC COVERING INDEX (order_id=?)")]),
        )
        .unwrap();
        let projected = |plan: &PortablePlan| {
            plan.nodes()
                .into_iter()
                .filter_map(|n| {
                    let (target, keys) = n.automatic_index_target()?;
                    Some((target.relation.as_str().to_owned(), keys.to_vec()))
                })
                .collect::<Vec<_>>()
        };
        let expected = projected(&plan);
        assert_eq!(expected, [("items".to_string(), vec!["order_id".to_string()])]);
        for node in &mut plan.root.children {
            node.props.clear();
            node.detail = None;
            node.object = Some("unrelated.display".into());
        }
        assert_eq!(projected(&plan), expected);
    }

    #[test]
    fn both_automatic_index_spellings_use_the_same_decoded_keys_and_relation() {
        let plan = from_fixture_rows(
            "",
            &rows(&[
                (1, 0, r#"SEARCH "sales.log" USING AUTOMATIC COVERING INDEX ("order.id"=? AND "line id"=?)"#),
                (2, 0, r#"AUTOMATIC COVERING INDEX ON "sales.log"("order.id", "line id")"#),
                (3, 0, "SEARCH sqlite_master USING AUTOMATIC COVERING INDEX (name=?)"),
                (4, 0, "SEARCH orders USING AUTOMATIC COVERING INDEX (id=? AND lower(key)=?)"),
            ]),
        )
        .unwrap();
        for step in &plan.root.children[..2] {
            let (target, keys) = step.automatic_index_target().unwrap();
            assert!(target.schema.is_none());
            assert_eq!(target.relation.as_str(), "sales.log");
            assert_eq!(keys, ["order.id", "line id"]);
        }
        assert!(plan.root.children[2].automatic_index_target().is_none());
        assert!(plan.root.children[3].automatic_index_target().unwrap().1.is_empty());
    }

    #[test]
    fn automatic_index_scope_is_required_and_a_display_table_is_not_a_proof() {
        for value in [
            serde_json::json!({"columns":["id"]}),
            serde_json::json!({"columns":["id"],"table":"main.orders"}),
            serde_json::json!({"columns":["id"],"table":"main.orders","on_catalog_table":true}),
        ] {
            assert!(serde_json::from_value::<PlanAutomaticIndex>(value).is_err());
        }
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
            assert!(parse_text(text).is_err(), "{text}");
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
                let plan = PlanWire::<NoNativePlanFacts>::new(plan).unwrap();
                let json = serde_json::to_vec(&plan).unwrap();
                let reopened: PlanWire<NoNativePlanFacts> = serde_json::from_slice(&json).unwrap();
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
        let plan = parse_text(tree).unwrap();
        assert!(plan.facts.estimated_cost_unavailable);
        assert!(plan.nodes().iter().all(|step| step.facts().estimated_rows_unavailable), "SQLite estimates no rows");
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
        assert_eq!(parse_text(list).unwrap().root.children.len(), 2);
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

    #[test]
    fn statement_relations_preserve_quoted_dots_schemas_and_reject_ambiguous_or_cte_targets() {
        // Quoted names with embedded dots and doubled quotes keep exact decoded components across aliases.
        let dotted = from_fixture_rows(
            r#"SELECT * FROM "orders.archive" AS "o.1" JOIN [items."2026"] [i""1] ON [i""1].id = "o.1".id"#,
            &rows(&[(1, 0, r#"SCAN "o.1""#), (2, 0, r#"SEARCH [i""1] USING AUTOMATIC COVERING INDEX (id=?)"#)]),
        )
        .unwrap();
        assert_eq!(
            dotted.root.children[0].names.relation.as_ref().unwrap(),
            &PlanRelationName { catalog: None, schema: None, relation: SqlIdent::new("orders.archive").unwrap() }
        );
        assert_eq!(dotted.root.children[0].names.alias.as_ref().unwrap().as_str(), "o.1");
        assert_eq!(
            dotted.root.children[1].names.relation.as_ref().unwrap(),
            &PlanRelationName { catalog: None, schema: None, relation: SqlIdent::new(r#"items."2026""#).unwrap() }
        );

        // Explicit schema qualifiers survive on both aliased and unaliased SQLite steps, including INDEXED BY / NOT INDEXED.
        let qualified = from_fixture_rows(
            r#"SELECT * FROM archive."orders.v2" INDEXED BY ix_v2 JOIN `temp`.`Events` AS e NOT INDEXED ON e.id = "orders.v2".id"#,
            &rows(&[(1, 0, r#"SEARCH "orders.v2" USING INDEX ix_v2 (id=?)"#), (2, 0, "SCAN e")]),
        )
        .unwrap();
        assert_eq!(
            qualified.root.children[0].names.relation.as_ref().unwrap(),
            &PlanRelationName {
                catalog: None,
                schema: Some(SqlIdent::new("archive").unwrap()),
                relation: SqlIdent::new("orders.v2").unwrap(),
            }
        );
        assert!(qualified.root.children[0].names.alias.is_none());
        assert_eq!(
            qualified.root.children[1].names.relation.as_ref().unwrap(),
            &PlanRelationName {
                catalog: None,
                schema: Some(SqlIdent::new("temp").unwrap()),
                relation: SqlIdent::new("Events").unwrap(),
            }
        );

        // Case-differing self-unions resolve deterministically regardless of branch order.
        let forward_case = from_fixture_rows(
            "SELECT id FROM Main.Orders o UNION ALL SELECT id FROM main.orders o",
            &rows(&[(1, 0, "SCAN o")]),
        )
        .unwrap();
        let reverse_case = from_fixture_rows(
            "SELECT id FROM main.orders o UNION ALL SELECT id FROM Main.Orders o",
            &rows(&[(1, 0, "SCAN o")]),
        )
        .unwrap();
        assert_eq!(forward_case.root.children[0].names.relation, reverse_case.root.children[0].names.relation);
        assert_eq!(
            forward_case.root.children[0].names.relation.as_ref().unwrap(),
            &PlanRelationName {
                catalog: None,
                schema: Some(SqlIdent::new("main").unwrap()),
                relation: SqlIdent::new("orders").unwrap(),
            }
        );

        // Multi-table duplicate aliases and duplicate schemas without distinct aliases remain unlinked in either order.
        for sql in [
            "SELECT (SELECT count(*) FROM orders o), (SELECT count(*) FROM items o)",
            "SELECT (SELECT count(*) FROM items o), (SELECT count(*) FROM orders o)",
            "SELECT * FROM main.orders JOIN archive.orders",
            "SELECT * FROM archive.orders JOIN main.orders",
            "SELECT * FROM orders JOIN archive.orders",
            "SELECT * FROM archive.orders JOIN orders",
        ] {
            let plan = from_fixture_rows(sql, &rows(&[(1, 0, "SCAN o"), (2, 0, "SCAN orders")])).unwrap();
            if sql.contains("items") {
                assert!(plan.root.children[0].names.relation.is_none(), "{sql}");
                assert_eq!(plan.root.children[0].object.as_deref(), Some("o"), "{sql}");
            } else {
                assert!(plan.root.children[1].names.relation.is_none(), "{sql}");
            }
        }

        // CTE names and CTE aliases never resolve to catalog relations or automatic-index advice.
        for (sql, detail) in [
            (
                "WITH orders AS (SELECT 1 AS id) SELECT * FROM orders",
                "SEARCH orders USING AUTOMATIC COVERING INDEX (id=?)",
            ),
            (
                "WITH recent AS (SELECT 1 AS id) SELECT * FROM recent AS r",
                "SEARCH r USING AUTOMATIC COVERING INDEX (id=?)",
            ),
        ] {
            let plan = from_fixture_rows(sql, &rows(&[(1, 0, detail)])).unwrap();
            assert!(plan.root.children[0].names.relation.is_none(), "{sql}");
            assert!(plan.root.children[0].automatic_index_target().is_none(), "{sql}");
        }

        // Native SQLite unquoted `schema.table` steps resolve when corroborated by the statement,
        // while structural collisions (`"aux.orders"` vs `aux.orders`) stay unlinked in either join order.
        let native_qualified = from_fixture_rows(
            r#"SELECT * FROM main.orders UNION ALL SELECT * FROM aux."ORDERS.2026""#,
            &rows(&[(1, 0, "SCAN main.orders"), (2, 0, "SCAN aux.ORDERS.2026")]),
        )
        .unwrap();
        assert_eq!(
            native_qualified.root.children[0].names.relation.as_ref().unwrap(),
            &PlanRelationName {
                catalog: None,
                schema: Some(SqlIdent::new("main").unwrap()),
                relation: SqlIdent::new("orders").unwrap(),
            }
        );
        assert_eq!(
            native_qualified.root.children[1].names.relation.as_ref().unwrap(),
            &PlanRelationName {
                catalog: None,
                schema: Some(SqlIdent::new("aux").unwrap()),
                relation: SqlIdent::new("ORDERS.2026").unwrap(),
            }
        );
        for collision_sql in
            [r#"SELECT * FROM "aux.orders" JOIN aux.orders"#, r#"SELECT * FROM aux.orders JOIN "aux.orders""#]
        {
            let collided = from_fixture_rows(collision_sql, &rows(&[(1, 0, "SCAN aux.orders")])).unwrap();
            assert!(collided.root.children[0].names.relation.is_none(), "{collision_sql}");
            assert!(collided.root.children[0].object.is_none(), "{collision_sql}");
        }
    }
}
