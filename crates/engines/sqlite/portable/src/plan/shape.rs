use std::collections::{HashMap, HashSet};

use culprit_model::{Error, Result, format, t};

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

pub(super) fn require_text_depth(text: &str, positioned: bool) -> Result<()> {
    validate_rows(&text_rows(text, positioned)?).map(drop)
}

pub(super) fn text_rows(text: &str, positioned: bool) -> Result<Vec<(i64, i64, String)>> {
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
                    culprit_model::message!("provider.sqlite.plan.not_a_step", line = number)
                } else {
                    culprit_model::message!("provider.sqlite.plan.invalid_step")
                };
                return Err(Error::invalid(message));
            };
            let depth = at / 3;
            if depth >= parents.len() {
                let message = if positioned {
                    culprit_model::message!("provider.sqlite.plan.skips_a_level", line = number)
                } else {
                    culprit_model::message!("provider.sqlite.plan.missing_parent_level")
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

// Each step adds both an object and a children array to saved JSON. Leave room below serde_json's recursion limit
// for node facts and the enclosing report, as well as for recursively inspecting the tree on worker threads.
pub(super) const MAX_DEPTH: usize = 32;
pub(super) const MAX_NODES: usize = 10_000;

pub(super) fn validate_rows(rows: &[(i64, i64, String)]) -> Result<HashMap<i64, Vec<usize>>> {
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
