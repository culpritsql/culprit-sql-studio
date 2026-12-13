use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(not(culprit_browser_catalog))]
use super::lexer::{Token, readings_for_grammar};
use crate::dialect::{GrammarProfile, PreviewLimit};
#[cfg(not(culprit_browser_catalog))]
use crate::{Error, Result, interactive::ResultSet, t};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SortDirection {
    Asc,
    Desc,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct ColumnSort {
    pub column: String,
    pub direction: SortDirection,
}

/// An explicitly requested, bounded table read. The filter is a WHERE expression, never a statement or clause.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct TablePreviewOptions {
    pub schema: String,
    pub table: String,
    pub filter: Option<String>,
    pub order: Option<ColumnSort>,
    pub limit: usize,
}

#[cfg(not(culprit_browser_catalog))]
#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct TablePreview {
    pub sql: String,
    pub result: ResultSet,
}

/// Keep a predicate inside its parentheses under every supported quoting mode. The full query still passes the
/// normal read-only classifier and server checks before execution; the database validates expression semantics.
#[cfg(not(culprit_browser_catalog))]
fn predicate<'a>(text: &'a str, grammar: &GrammarProfile) -> Result<&'a str> {
    let text = text.trim();
    if text.len() > 16 * 1024 {
        return Err(Error::invalid(t!("core.sql.preview.filter_too_long")).with_hint(t!("core.sql.preview.use_editor")));
    }
    for tokens in readings_for_grammar(text, grammar)? {
        let mut depth = 0;
        for token in tokens {
            let invalid = match token {
                Token::Punct('(') => {
                    depth += 1;
                    false
                }
                Token::Punct(')') => {
                    depth -= 1;
                    depth < 0
                }
                Token::Semicolon(_) => true,
                Token::Word(word) if depth == 0 => [
                    "SELECT",
                    "WITH",
                    "FROM",
                    "WHERE",
                    "UNION",
                    "INTERSECT",
                    "EXCEPT",
                    "ORDER",
                    "GROUP",
                    "HAVING",
                    "LIMIT",
                    "OFFSET",
                    "FETCH",
                    "INTO",
                    "FOR",
                    "WINDOW",
                    "OPTION",
                    "RETURNING",
                ]
                .iter()
                .any(|keyword| word.eq_ignore_ascii_case(keyword)),
                _ => false,
            };
            if invalid {
                return Err(filter_error());
            }
        }
        if depth != 0 {
            return Err(filter_error());
        }
    }
    Ok(text)
}

#[cfg(not(culprit_browser_catalog))]
fn filter_error() -> Error {
    Error::invalid(t!("core.sql.preview.filter_invalid")).with_hint(t!("core.sql.preview.filter_example"))
}

#[cfg(not(culprit_browser_catalog))]
pub fn table_preview_sql_for_grammar(grammar: &GrammarProfile, options: &TablePreviewOptions) -> Result<String> {
    let filter = options
        .filter
        .as_deref()
        .filter(|filter| !filter.trim().is_empty())
        .map(|filter| predicate(filter, grammar))
        .transpose()?;
    render_preview(grammar, options, filter)
        .map(|preview| preview.sql)
        .ok_or_else(|| Error::invalid(t!("core.sql.preview.choose_table")))
}

#[derive(Serialize, TS, Debug)]
pub struct EditorPreview {
    pub sql: String,
    pub limit: usize,
}

/// The offline editor does not support predicates. Reject them rather than silently dropping a filter.
pub fn unfiltered_editor_preview(grammar: &GrammarProfile, options: &TablePreviewOptions) -> Option<EditorPreview> {
    if options.filter.as_deref().is_some_and(|filter| !filter.trim().is_empty()) {
        return None;
    }
    render_preview(grammar, options, None)
}

fn render_preview(
    grammar: &GrammarProfile,
    options: &TablePreviewOptions,
    filter: Option<&str>,
) -> Option<EditorPreview> {
    let limit = options.limit.clamp(1, crate::limits::MAX_RESULT_ROWS);
    // Always quote catalog names, including lowercase reserved words. The advice dialect may omit simple quotes.
    let quote = |name: &str| grammar.quote_strict(name).ok();
    let name = format!("{}.{}", quote(&options.schema)?, quote(&options.table)?);
    let mut sql = match grammar.preview_limit {
        PreviewLimit::Top => format!("SELECT TOP ({limit}) * FROM {name}"),
        PreviewLimit::TrailingLimit => format!("SELECT * FROM {name}"),
    };
    if let Some(filter) = filter {
        // A trailing line comment cannot swallow the closing parenthesis or result limit.
        sql.push_str(&format!(" WHERE (\n{filter}\n)"));
    }
    if let Some(order) = &options.order {
        let direction = match order.direction {
            SortDirection::Asc => "ASC",
            SortDirection::Desc => "DESC",
        };
        sql.push_str(&format!(" ORDER BY {} {direction}", quote(&order.column)?));
    }
    if matches!(grammar.preview_limit, PreviewLimit::TrailingLimit) {
        sql.push_str(&format!(" LIMIT {limit}"));
    }
    Some(EditorPreview { sql, limit })
}
