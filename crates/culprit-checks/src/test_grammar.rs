//! Engine-independent lexical fixtures shared by the statement evidence tests.

use culprit_model::dialect::{
    Backslash, DashCommentRule, DollarQuote, DoubleQuote, GrammarProfile, HashLineComment, IdentifierQuote,
    LineCommentEnd, PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
};

pub(crate) const fn test_grammar(
    strict_identifier_quote: IdentifierQuote,
    accept_bracket_identifiers: bool,
    accept_backtick_identifiers: bool,
    hash_line_comment: HashLineComment,
) -> GrammarProfile {
    GrammarProfile {
        editor_batch_word: None,
        editor_configuration_section: None,
        strict_identifier_quote,
        modes: &[SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier }],
        default_double_quote: DoubleQuote::Identifier,
        default_string_backslash_escapes: false,
        ansi_quotes_sql_mode: false,
        accept_bracket_identifiers,
        accept_backtick_identifiers,
        unambiguous_double_quoted_identifiers: true,
        backtick_identifier_backslash_escapes: false,
        double_quoted_identifier_backslash_escapes: false,
        reject_identifier_backslashes_for_catalog_lookup: false,
        lowercase_bare_catalog_identifiers: false,
        catalog_identifier_case_may_be_ambiguous: false,
        statement_word_extra_continue: b"",
        predicate_case: PredicateCase::FoldAll,
        bare_predicate_keywords: &[],
        reserved_identifiers: &[],
        regular_identifier: culprit_model::dialect::RegularIdentifier::ASCII_WORD,
        dollar_quote: DollarQuote::Disabled,
        as_dollar_routine_bodies: false,
        unicode_quotes: None,
        parenthesized_parameter_prefixes: b"",
        e_prefixed_string_escapes: false,
        escape_string_continuation_space: b"",
        hash_line_comment,
        slash_line_comments: false,
        line_comment_end: LineCommentEnd::Lf,
        read_dash_comment: DashCommentRule::Always,
        span_dash_comment: DashCommentRule::Always,
        nested_block_comments: false,
        executable_comments: false,
        unclosed_quote_after_separator_is_error: false,
        fingerprint_named_parameters: b"",
        fingerprint_dollar_number_parameters: false,
        fingerprint_fold_unary_sign: true,
        fingerprint_interval_unit_prefix: None,
        insert_format_has_raw_payload: false,
        setting_text_literal: SettingTextLiteral::DoubledQuote,
        preview_limit: PreviewLimit::TrailingLimit,
        limit_offset_comma: false,
        counter_return: None,
        implicit_statement_boundary: None,
        maintenance: None,
        redact_template_leads: &[],
        redact_ddl_modifiers: &[],
        redact_definition_kinds: &[],
        own_syntax: None,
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
        compilation_recheck_directive: None,
    }
}

pub(crate) static BRACKET_GRAMMAR: GrammarProfile =
    test_grammar(IdentifierQuote::BracketDoubling, true, false, HashLineComment::Disabled);
pub(crate) static DOUBLE_GRAMMAR: GrammarProfile =
    test_grammar(IdentifierQuote::DoubleQuoteDoubling, false, false, HashLineComment::Disabled);
/// It knows these statements, so it hides only their values. The others don't know any, and hide the whole text.
pub(crate) static STATEMENT_GRAMMAR: GrammarProfile = GrammarProfile {
    redact_template_leads: &["SELECT", "INSERT", "UPDATE"],
    ..test_grammar(IdentifierQuote::DoubleQuoteDoubling, false, false, HashLineComment::Disabled)
};
pub(crate) static BACKTICK_GRAMMAR: GrammarProfile =
    test_grammar(IdentifierQuote::BacktickDoubling, false, true, HashLineComment::Always);
