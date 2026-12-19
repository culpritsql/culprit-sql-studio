//! Grammar-driven SQL display and scanning helpers. No policy selection happens here.

use crate::{dialect::lexical::skip_quoted_bytes, error_detail::LexError};

pub use crate::dialect::lexical::{clean_identifier, identifier_parts};

mod editor;
pub use editor::{CapturedEditorQuery, PreparedEditorSql, prepare_captured_query, prepare_editor_sql};

mod statement;
pub use statement::{
    leading_keyword, main_statement, statement_body, statement_body_for_grammar, without_parameter_list,
};

pub mod fingerprint;
mod inspect;
pub mod lexer;
mod pagination;
pub(crate) mod qualifiers;
pub(crate) mod redact;
#[cfg(not(culprit_browser_catalog))]
mod safety;
pub mod scanner;

#[cfg(not(culprit_browser_catalog))]
pub(crate) use inspect::table_refs_for_grammar;
pub use inspect::{
    StatementRelation, StatementTableRef, StatementTableRefs, creates_index_for_grammar,
    creates_unfiltered_index_for_grammar, identifier_without_escapes, references_table_for_grammar,
    statement_table_refs_for_grammar, table_aliases_for_grammar, table_aliases_for_reading, tables_in_for_grammar,
};

pub use pagination::{has_limit_for_grammar, limit_count_for_grammar, offset_count_for_grammar};
pub use redact::*;
#[cfg(not(culprit_browser_catalog))]
pub use safety::{
    StatementCheck, check_for_grammar, read_only_statement_for_grammar, reads_only_for_grammar,
    single_statement_for_grammar, statement_spans,
};

/// The byte after the closing `*/`. The grammar decides whether inner openers increase depth.
pub fn block_comment_end(bytes: &[u8], from: usize, nests: bool) -> std::result::Result<usize, LexError> {
    if !nests {
        return bytes
            .get(from..)
            .and_then(|tail| tail.strip_prefix(b"/*"))
            .and_then(|body| body.windows(2).position(|pair| pair == b"*/"))
            .map(|offset| from + offset + 4)
            .ok_or(LexError::UnclosedComment);
    }
    let mut depth = 0usize;
    let mut i = from;
    while i + 1 < bytes.len() {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else {
            i += 1;
        }
    }
    Err(LexError::UnclosedComment)
}

/// The text up to the parenthesis that closes the one just opened, skipping over quoted strings and delimited names.
pub fn balanced_parens(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut depth = 1i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = skip_quoted_bytes(bytes, i, bytes[i], false);
                continue;
            }
            b'[' => {
                i = skip_quoted_bytes(bytes, i, b']', false);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[..i];
                }
            }
            _ => {}
        }
        i += 1;
    }
    text
}

/// Strip outer balanced parentheses and surrounding whitespace: `((a = 1))` → `a = 1`.
pub fn strip_outer_parens(mut text: &str) -> &str {
    loop {
        let s = text.trim();
        if s.starts_with('(') && s.ends_with(')') && balanced_parens(&s[1..]).len() == s.len() - 2 {
            text = &s[1..s.len() - 1];
        } else {
            return s;
        }
    }
}

/// The parts of a condition ANDed at its top level, outer parentheses removed:
/// `((a = 1) AND (b > 2 OR c < 3))` → `a = 1`, `b > 2 OR c < 3`.
/// Respects quoted strings (`'a and b'`), delimited identifiers (`[a and b]`) and `BETWEEN x AND y`.
pub fn split_top_level_and(text: &str) -> Vec<&str> {
    let text = strip_outer_parens(text);
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut between_pending = false;
    let mut i = 0;
    let boundary_before = |pos: usize| pos > 0 && (bytes[pos - 1].is_ascii_whitespace() || bytes[pos - 1] == b')');
    let boundary_after = |pos: usize| {
        pos < bytes.len()
            && (bytes[pos].is_ascii_whitespace() || matches!(bytes[pos], b'(' | b'[' | b'"' | b'`' | b'\''))
    };
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = skip_quoted_bytes(bytes, i, bytes[i], false);
                continue;
            }
            b'[' => {
                i = skip_quoted_bytes(bytes, i, b']', false);
                continue;
            }
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            _ if depth == 0
                && boundary_before(i)
                && bytes.get(i..i + 7).is_some_and(|w| w.eq_ignore_ascii_case(b"between"))
                && boundary_after(i + 7) =>
            {
                between_pending = true;
                i += 7;
                continue;
            }
            _ if depth == 0
                && boundary_before(i)
                && bytes.get(i..i + 3).is_some_and(|w| w.eq_ignore_ascii_case(b"and"))
                && boundary_after(i + 3) =>
            {
                if between_pending {
                    between_pending = false;
                    i += 3;
                    continue;
                }
                parts.push(strip_outer_parens(&text[start..i]));
                start = i + 3;
                i += 3;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(strip_outer_parens(&text[start..]));
    parts.into_iter().filter(|p| !p.is_empty()).collect()
}

/// Extract Marginalia / SqlCommenter `file='...'`, `source='...'`, `filepath='...'`, and `line='...'` provenance tags
/// from true SQL block comments (`/* ... */`) recognized by `grammar`, ignoring comments disguised inside string
/// literals, delimited identifiers, or line comments.
pub fn extract_source_locations(sql: &str, grammar: &crate::dialect::GrammarProfile) -> Vec<String> {
    let Some(comments) = lexer::block_comments_in_prefix_for_grammar(sql, grammar).ok().flatten() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for raw_comment in comments {
        let Some(comment) = raw_comment.strip_prefix("/*").and_then(|rest| rest.strip_suffix("*/")) else {
            continue;
        };
        let mut file_val: Option<String> = None;
        let mut line_val: Option<String> = None;
        for token in comment.split([',', ' ', '\t', '\n', '\r']) {
            let token = token.trim();
            if let Some((k, v)) = token.split_once(['=', ':']) {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim_matches(['\'', '"', '`']).trim();
                if val.is_empty() || val.len() > 256 || val.chars().any(char::is_control) {
                    continue;
                }
                match key.as_str() {
                    "file" | "source" | "filepath" => file_val = Some(val.to_owned()),
                    "line" => line_val = Some(val.to_owned()),
                    _ => {}
                }
            }
        }
        if let Some(f) = file_val {
            let loc = match line_val {
                Some(l) => format!("{f}:{l}"),
                None => f,
            };
            if !found.contains(&loc) {
                found.push(loc);
            }
        }
    }
    found
}

#[cfg(not(culprit_browser_catalog))]
mod inspect_ext;
#[cfg(not(culprit_browser_catalog))]
mod maintenance;
#[cfg(not(culprit_browser_catalog))]
mod predicate;
mod preview;
pub use preview::{ColumnSort, EditorPreview, SortDirection, TablePreviewOptions, unfiltered_editor_preview};
#[cfg(not(culprit_browser_catalog))]
mod session;

#[cfg(not(culprit_browser_catalog))]
pub use inspect_ext::{
    ReadDestination, ReturnedUpdate, cte_write_target_for_grammar, extract_call_site, has_compilation_directive,
    isolated_counter_update_for_grammar, read_destination_for_grammar, resolve_write_targets_for_grammar,
    returned_update_for_grammar, write_relation_for_grammar,
};
#[cfg(not(culprit_browser_catalog))]
pub use maintenance::maintenance_statement_for_grammar;
#[cfg(not(culprit_browser_catalog))]
pub use predicate::same_predicate;
#[cfg(not(culprit_browser_catalog))]
pub use preview::{TablePreview, table_preview_sql_for_grammar};
#[cfg(not(culprit_browser_catalog))]
pub use session::is_session_statement;

#[cfg(test)]
mod provenance_tests {
    use super::extract_source_locations;
    use crate::dialect::{
        Backslash, DashCommentRule, DollarQuote, DoubleQuote, GrammarProfile, HashLineComment, IdentifierQuote,
        LineCommentEnd, PredicateCase, PreviewLimit, RegularIdentifier, SettingTextLiteral, SqlMode,
    };

    static TEST_GRAMMAR: GrammarProfile = GrammarProfile {
        editor_batch_word: None,
        editor_configuration_section: None,
        strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
        modes: &[
            SqlMode { backslash: Backslash::Escapes, double_quote: DoubleQuote::Identifier },
            SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
        ],
        default_double_quote: DoubleQuote::Identifier,
        default_string_backslash_escapes: false,
        ansi_quotes_sql_mode: false,
        accept_bracket_identifiers: false,
        accept_backtick_identifiers: false,
        unambiguous_double_quoted_identifiers: true,
        backtick_identifier_backslash_escapes: false,
        double_quoted_identifier_backslash_escapes: false,
        reject_identifier_backslashes_for_catalog_lookup: false,
        lowercase_bare_catalog_identifiers: true,
        catalog_identifier_case_may_be_ambiguous: false,
        statement_word_extra_continue: b"",
        predicate_case: PredicateCase::FoldAll,
        bare_predicate_keywords: &[],
        reserved_identifiers: &[],
        regular_identifier: RegularIdentifier::ASCII_WORD,
        dollar_quote: DollarQuote::IdentifierTag,
        as_dollar_routine_bodies: false,
        unicode_quotes: None,
        parenthesized_parameter_prefixes: b"",
        e_prefixed_string_escapes: true,
        escape_string_continuation_space: b"",
        hash_line_comment: HashLineComment::Disabled,
        slash_line_comments: false,
        line_comment_end: LineCommentEnd::CrOrLf,
        read_dash_comment: DashCommentRule::Always,
        span_dash_comment: DashCommentRule::Always,
        nested_block_comments: true,
        executable_comments: false,
        unclosed_quote_after_separator_is_error: false,
        fingerprint_named_parameters: b"",
        fingerprint_dollar_number_parameters: true,
        fingerprint_fold_unary_sign: true,
        fingerprint_interval_unit_prefix: None,
        insert_format_has_raw_payload: false,
        setting_text_literal: SettingTextLiteral::EscapePrefixRejectNul,
        preview_limit: PreviewLimit::TrailingLimit,
        limit_offset_comma: false,
        counter_return: None,
        implicit_statement_boundary: None,
        maintenance: None,
        redact_template_leads: &["SELECT"],
        redact_ddl_modifiers: &[],
        redact_parameter_header: false,
        redact_explain_forms: &[],
        redact_explain_paren_options: &[],
        redact_known_non_template_leads: &[],
        redact_batch_terminator: None,
        redact_implicit_boundary_words: &[],
        redact_implicit_boundary_exceptions: &[],
        redact_cut_clauses: &[],
        redact_external_relation_functions: &[],
        redact_parameter_markers: &[],
        redact_pattern_operators: &[],
        two_part_relation_leads_with_database: false,
        redact_two_part_builtin_qualifiers: &[],
        compilation_recheck_directive: None,
    };

    #[test]
    fn extract_source_locations_ignores_comment_markers_inside_sql_literals_and_line_comments() {
        let sql = "/* file='app/models/order.rb',line=42 */ SELECT '/* file=fake.rb,line=1 */', \"/* file=ident.rb:9 */\" FROM orders -- /* file=line_comment.rb,line=7 */\n WHERE note = $$/* source=dollar.rb,line=3 */$$";
        assert_eq!(extract_source_locations(sql, &TEST_GRAMMAR), vec!["app/models/order.rb:42"]);
    }
}
