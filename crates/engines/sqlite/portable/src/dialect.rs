//! SQLite's identifier, DDL and token policies.

#[cfg(feature = "native-profile")]
use culprit_model::Result;
use culprit_model::dialect::{
    Backslash, DashCommentRule, Dialect, DoubleQuote, EmptyIdentifier, GrammarProfile, IdentifierQuote, IndexKeys,
    NewIndex, PredicateCase, PreviewLimit, ReadSafetyProfile, SettingTextLiteral, SqlMode,
    identifier_token_end_for_grammar, unique,
};
#[cfg(feature = "native-profile")]
use culprit_model::dialect::{CreateIndexGrammar, MaintenanceGrammar, MaintenanceKind, SqlToken, maintenance::word};

pub(super) struct Sqlite;

impl Dialect for Sqlite {
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        if ident.is_empty() {
            return Err(EmptyIdentifier);
        }
        Ok(format!("\"{}\"", ident.replace('"', "\"\"")))
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // No INCLUDE and no online build: SQLite builds an index under the database's write lock, so writers wait.
        // A SQLite index lives in its table's schema, which is written before the index name.
        let qualified = identifier_token_end_for_grammar(&GRAMMAR, index.target).and_then(|at| {
            let leaf = index.target[at..].trim_start().strip_prefix('.')?.trim_start();
            Some((index.target[..at].trim_end(), leaf))
        });
        let quoted_name = self.quote(index.name).ok()?;
        let keys = key_source.render(self, index, false).ok()?;
        let (name, target) = match qualified {
            Some((schema, leaf)) => (format!("{schema}.{quoted_name}"), leaf),
            None => {
                if let IndexKeys::Statement { table_schema, .. } = key_source
                    && !table_schema.eq_ignore_ascii_case("main")
                {
                    return None;
                }
                (quoted_name, index.target)
            }
        };
        let mut sql = format!("CREATE {}INDEX IF NOT EXISTS {name}\n    ON {target} ({keys})", unique(index));
        if let Some(filter) = index.filter {
            sql.push_str(&format!("\n    WHERE {filter}"));
        }
        sql.push_str(";\n-- SQLite builds an index under the database's write lock: writers wait until it finishes.");
        Some(sql)
    }

    fn drop_index(&self, schema: &str, _table: &str, index: &str) -> String {
        match self.qualified(&[schema, index]) {
            Ok(name) => format!("DROP INDEX IF EXISTS {name};"),
            Err(_) => String::new(),
        }
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE {target};"))
    }

    fn end_session(&self, _session: &str) -> Option<String> {
        None
    }
}

pub static GRAMMAR: GrammarProfile = GrammarProfile {
    editor_batch_word: None,
    editor_configuration_section: None,
    strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
    modes: &[
        SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
        SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
    ],
    default_double_quote: DoubleQuote::Identifier,
    default_string_backslash_escapes: false,
    ansi_quotes_sql_mode: false,
    accept_bracket_identifiers: true,
    accept_backtick_identifiers: true,
    unambiguous_double_quoted_identifiers: true,
    backtick_identifier_backslash_escapes: false,
    double_quoted_identifier_backslash_escapes: false,
    reject_identifier_backslashes_for_catalog_lookup: false,
    lowercase_bare_catalog_identifiers: false,
    catalog_identifier_case_may_be_ambiguous: true,
    statement_word_extra_continue: b"@#",
    predicate_case: PredicateCase::FoldAll,
    bare_predicate_keywords: &[],
    reserved_identifiers: &[],
    // SQLite bare identifiers: a letter or `_`, then letters, digits, `_` or `$`.
    regular_identifier: culprit_model::dialect::RegularIdentifier {
        start: culprit_model::dialect::IdentifierChars { letters: true, digits: false, extra: b"_" },
        rest: culprit_model::dialect::IdentifierChars { letters: true, digits: true, extra: b"_$" },
    },
    dollar_quote: culprit_model::dialect::DollarQuote::Disabled,
    as_dollar_routine_bodies: false,
    unicode_quotes: None,
    parenthesized_parameter_prefixes: b"$:@#",
    e_prefixed_string_escapes: false,
    escape_string_continuation_space: b"",
    hash_line_comment: culprit_model::dialect::HashLineComment::Disabled,
    slash_line_comments: false,
    line_comment_end: culprit_model::dialect::LineCommentEnd::Lf,
    read_dash_comment: DashCommentRule::Always,
    span_dash_comment: DashCommentRule::Always,
    // The bundled tokenizer's CC_SLASH stops at the first closing delimiter.
    nested_block_comments: false,
    executable_comments: false,
    unclosed_quote_after_separator_is_error: false,
    fingerprint_named_parameters: b":@$",
    fingerprint_dollar_number_parameters: true,
    fingerprint_fold_unary_sign: true,
    fingerprint_interval_unit_prefix: None,
    insert_format_has_raw_payload: false,
    setting_text_literal: SettingTextLiteral::DoubledQuote,
    preview_limit: PreviewLimit::TrailingLimit,
    limit_offset_comma: true,
    counter_update_last_insert_id: false,
    implicit_statement_boundary: None,
    #[cfg(feature = "native-profile")]
    maintenance: Some(&MaintenanceGrammar {
        classify_non_create: classify_maintenance,
        create_index: Some(CreateIndexGrammar {
            modifiers: &["UNIQUE"],
            or_replace: false,
            concurrently: false,
            if_not_exists: true,
            omitted_name: false,
            using_before_on: false,
            only_after_on: false,
        }),
    }),
    #[cfg(not(feature = "native-profile"))]
    maintenance: None,
    redact_template_leads: &["SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "REPLACE", "VALUES"],
    redact_ddl_modifiers: &["TEMP", "TEMPORARY", "UNIQUE"],
    redact_parameter_header: false,
    redact_explain_forms: &[&["QUERY", "PLAN"], &[]],
    redact_explain_paren_options: &[],
    redact_known_non_template_leads: &[
        &["CREATE", "TRIGGER"],
        &["DROP", "TRIGGER"],
        &["CREATE"],
        &["ALTER"],
        &["DROP"],
        &["EXPLAIN"],
        &["PRAGMA"],
        &["ATTACH"],
        &["DETACH"],
        &["VACUUM"],
        &["ANALYZE"],
        &["REINDEX"],
        &["BEGIN"],
        &["COMMIT"],
        &["END"],
        &["ROLLBACK"],
        &["SAVEPOINT"],
        &["RELEASE"],
    ],
    redact_batch_terminator: None,
    redact_implicit_boundary_words: &[],
    redact_implicit_boundary_exceptions: &[],
    redact_cut_clauses: &[culprit_model::dialect::RedactCutClause::any_depth(&["PASSWORD"])],
    redact_external_relation_functions: &["load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"],
    redact_parameter_markers: &["?", "$N", "@name", ":name"],
    redact_pattern_operators: &["LIKE"],
    two_part_relation_leads_with_database: true,
    redact_two_part_builtin_qualifiers: &["main", "temp"],
    compilation_recheck_directive: None,
};

pub(super) static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function: |_| false,
    read_starts: &["SELECT", "WITH", "VALUES", "EXPLAIN"],
    side_effect_functions: &["load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"],
    side_effect_family: |_| false,
    deny_advisory_function_names: false,
    deny_explain_pragma: true,
    deny_next_value_for: true,
};

#[cfg(feature = "native-profile")]
fn classify_maintenance(tokens: &[SqlToken<'_>]) -> Result<Option<MaintenanceKind>> {
    Ok(if word(tokens, 0, "REINDEX") {
        Some(MaintenanceKind::IndexReindex)
    } else if word(tokens, 0, "VACUUM") {
        Some(MaintenanceKind::Vacuum)
    } else if word(tokens, 0, "ANALYZE") {
        Some(MaintenanceKind::Statistics)
    } else {
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::dialect::Online;

    #[test]
    fn index_ddl_places_the_schema_on_the_index_name() {
        let index = NewIndex {
            target: "\"archive\".\"stock\"",
            unique: false,
            name: "ix\"stock",
            keys: &["sku DESC".into()],
            include: &["payload".into()],
            filter: Some("active = 1"),
            online: Online::Yes,
        };
        assert_eq!(
            Sqlite.create_index(&index).as_deref(),
            Some(
                "CREATE INDEX IF NOT EXISTS \"archive\".\"ix\"\"stock\"\n    ON \"stock\" (\"sku\" DESC)\n    WHERE active = 1;\n-- SQLite builds an index under the database's write lock: writers wait until it finishes."
            ),
        );
        assert_eq!(Sqlite.refresh_statistics(index.target).as_deref(), Some("ANALYZE \"archive\".\"stock\";"));
        let unqualified = NewIndex { target: "stock", ..index };
        let attached = IndexKeys::Statement { keys: &["sku"], table_schema: "archive" };
        assert_eq!(Sqlite.create_index_with_keys(&unqualified, attached), None);
    }

    #[test]
    fn read_admission_keeps_sqlite_quoting_and_side_effect_rules() {
        assert_eq!(GRAMMAR.quote_strict("a\"b").unwrap(), "\"a\"\"b\"");
        assert!(!GRAMMAR.nested_block_comments);
        assert!(GRAMMAR.implicit_statement_boundary.is_none());
        assert_eq!(READ_SAFETY.read_starts, ["SELECT", "WITH", "VALUES", "EXPLAIN"]);
        assert_eq!(
            READ_SAFETY.side_effect_functions,
            ["load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"]
        );
        assert!(READ_SAFETY.deny_explain_pragma);
        assert!(READ_SAFETY.deny_next_value_for);
    }
}
