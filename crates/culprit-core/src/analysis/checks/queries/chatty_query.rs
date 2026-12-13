//! Supply admitted application statements and counter-update shapes to the round-trip diagnosis.

use super::{
    Category, CheckInfo, Finding, QueryStat, first_verb, is_monitoring_query_for_check, main_statement,
    query_handle_of, squeeze, write_target_in,
};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::chatty_query::{ChattyDiagnosis, WriteKind};
use culprit_model::t;

const ID: &str = "chatty-query";

pub fn chatty_query_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.chatty_query.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.chatty_query),
        requires: vec![],
        description: t!("check.chatty_query.info.description"),
    }
}

check!(
    ChattyQueryCheck: chatty_query_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Work)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> ChattyDiagnosis {
    let snapshot = source.wire();
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let grammar = source.engine().grammar();
    let selected = snapshot
        .queries()
        .iter()
        .enumerate()
        .filter(|(_, query)| {
            !is_monitoring_query_for_check(query, plans, source.engine().spec())
                && !culprit_model::sql::is_session_statement(&query.text)
        })
        .map(|(position, query)| (position, write_kind(&query.text, grammar)))
        .collect();
    ChattyDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), selected),
        query_handle_of,
        crate::native_spec(source.engine()).waits().history,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

fn write_kind(text: &str, grammar: &culprit_model::dialect::grammar::GrammarProfile) -> WriteKind {
    let main = main_statement(text);
    match first_verb(main).map(|(_, verb)| verb) {
        Some("update") => match (counter_column(main), write_target_in(text, grammar)) {
            (Some(column), Some(table)) => {
                let table = table.rsplit('.').next().unwrap_or(&table).to_string();
                WriteKind::Counter {
                    isolated: culprit_model::sql::isolated_counter_update_for_grammar(text, grammar, &column),
                    column,
                    table,
                }
            }
            _ => WriteKind::Update,
        },
        Some("delete") => WriteKind::Delete,
        _ => WriteKind::Insert,
    }
}

/// The column an UPDATE adds to and returns: `SET [n] = [t].[n] + 1 … OUTPUT INSERTED.[n]`, `SET n = n + 1 RETURNING
/// n`, `SET n += 1 OUTPUT …`, MySQL's `SET n = LAST_INSERT_ID(n + 1)`. None for an update that returns nothing, or
/// changes no column by adding to it.
fn counter_column(text: &str) -> Option<String> {
    let lower = squeeze(text);
    // A keyword as a word: squeezed text writes `where (` as `where(`.
    let keyword = |text: &str, word: &str| {
        text.match_indices(word).map(|(at, _)| at).find(|at| {
            text[at + word.len()..].chars().next().is_none_or(|c| c == ' ' || c == '(') && text[..*at].ends_with(' ')
        })
    };
    let set = keyword(&lower, "set")? + "set".len();
    let rest = &lower[set..];
    // The assignments end where the statement says what it returns, or which rows.
    let end = ["output", "returning", "where", "from"].into_iter().filter_map(|k| keyword(rest, k)).min();
    let assignments = &rest[..end.unwrap_or(rest.len())];
    let returns = ["output", "returning"].into_iter().any(|k| keyword(rest, k).is_some());
    let leaf = |name: &str| name.trim().rsplit('.').next().unwrap_or("").to_string();
    let (mut depth, mut start) = (0i32, 0);
    let mut parts = Vec::new();
    for (i, c) in assignments.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&assignments[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&assignments[start..]);
    parts.into_iter().find_map(|part| {
        if let Some((column, _)) = part.split_once("+=") {
            return returns.then(|| leaf(column));
        }
        let (column, value) = part.split_once('=')?;
        let column = leaf(column);
        let value = value.trim();
        // MySQL hands the new value back through LAST_INSERT_ID(n + 1).
        let (value, handed_back) = match value.strip_prefix("last_insert_id(") {
            Some(inner) => (inner, true),
            None => (value, returns),
        };
        let (first, added) = value.split_once('+')?;
        (handed_back && !column.is_empty() && leaf(first) == column && !added.trim().is_empty()).then_some(column)
    })
}

pub(super) fn counter_kind(query: &QueryStat, profile: &culprit_model::Profile) -> Option<bool> {
    match write_kind(&query.text, profile.grammar()) {
        WriteKind::Counter { isolated, .. } => Some(isolated),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
