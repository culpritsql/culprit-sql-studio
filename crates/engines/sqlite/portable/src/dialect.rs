//! SQLite's identifier, DDL and token policies.

#[cfg(feature = "native-profile")]
use culprit_model::Result;
use culprit_model::dialect::{
    Backslash, DashCommentRule, Dialect, DoubleQuote, EmptyIdentifier, GrammarProfile, IdentifierQuote, NewIndex,
    PredicateCase, PreviewLimit, ReadSafetyProfile, SettingTextLiteral, SqlMode, identifier_token_end_for_grammar,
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

    fn create_index_with_keys(&self, index: &NewIndex) -> Option<String> {
        // No online build: SQLite builds an index under the database's write lock, so writers wait.
        // A SQLite index lives in its table's schema, which is written before the index name.
        let qualified = identifier_token_end_for_grammar(&GRAMMAR, index.target).and_then(|at| {
            let leaf = index.target[at..].trim_start().strip_prefix('.')?.trim_start();
            Some((index.target[..at].trim_end(), leaf))
        });
        let quoted_name = self.quote(index.name).ok()?;
        let keys = index.keys.join(", ");
        let (name, target) = match qualified {
            Some((schema, leaf)) => (format!("{schema}.{quoted_name}"), leaf),
            None if index.table_schema.eq_ignore_ascii_case("main") => (quoted_name, index.target),
            None => return None,
        };
        Some(format!(
            "CREATE INDEX IF NOT EXISTS {name}\n    ON {target} ({keys});\n-- SQLite builds an index under the database's write lock: writers wait until it finishes."
        ))
    }

    fn create_index_advice(&self, index: &culprit_model::NewIndexSpec<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceRelation, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::CREATE_KW);
        if index.unique {
            b.fragment(frag::UNIQUE_KW);
        }
        b.fragment(frag::INDEX_IF_NOT_EXISTS);
        let leaf_table = match index.target {
            AdviceRelation::Table(table) => {
                b.identifier(index.name, EngineQuote);
                table
            }
            AdviceRelation::Qualified { schema, table } => {
                if schema.is_empty() {
                    b.identifier(index.name, EngineQuote);
                } else {
                    b.qualified_object(&[schema, index.name], &frag::ADVICE_SYNTAX, EngineQuote);
                }
                table
            }
            AdviceRelation::Parts(parts) => {
                let effective = if parts.len() == 2 && parts[0].is_empty() { &parts[1..] } else { parts };
                match effective.split_last() {
                    Some((&table, prefix)) if !prefix.is_empty() => {
                        let mut index_parts = prefix.to_vec();
                        index_parts.push(index.name);
                        b.qualified_object(&index_parts, &frag::ADVICE_SYNTAX, EngineQuote);
                        table
                    }
                    Some((&table, _)) => {
                        b.identifier(index.name, EngineQuote);
                        table
                    }
                    None => {
                        b.identifier(index.name, EngineQuote);
                        ""
                    }
                }
            }
        };
        b.fragment(frag::ON_NEWLINE)
            .identifier(leaf_table, EngineQuote)
            .fragment(frag::SPACE_OPEN_PAREN)
            .index_keys(index.keys, false, &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(frag::CLOSE_PAREN);
        if let Some(filter) = index.filter {
            b.fragment(frag::WHERE_NEWLINE).expression(filter);
        }
        b.fragment(frag::WRITE_LOCK_NOTE);
        Some(b.build())
    }

    fn drop_index_advice(&self, schema: &str, _table: &str, index: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::DROP_INDEX_IF_EXISTS)
            .qualified_object(&[schema, index], &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(frag::SEMICOLON);
        Some(b.build())
    }

    fn refresh_statistics_advice(&self, target: culprit_model::AdviceRelation<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::ANALYZE).relation(target, &frag::ADVICE_SYNTAX, EngineQuote).fragment(frag::SEMICOLON);
        Some(b.build())
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        crate::advice_fragments::ADVICE_FRAGMENTS
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        Some(&crate::advice_fragments::ADVICE_SYNTAX)
    }

    fn end_session_advice(&self, _session: &str) -> Option<culprit_model::AdviceSql> {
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
    counter_return: Some(culprit_model::dialect::CounterReturn::Projection {
        clause: "RETURNING",
        updated_row: None,
        add_assignment: false,
    }),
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
    redact_definition_kinds: &["TRIGGER"],
    own_syntax: None,
    redact_explain_forms: &[&["QUERY", "PLAN"], &[]],
    redact_explain_paren_options: &[],
    redact_known_non_template_leads: &[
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
        &["BEGIN", "TRANSACTION"],
        &["BEGIN", "DEFERRED"],
        &["BEGIN", "DEFERRED", "TRANSACTION"],
        &["BEGIN", "IMMEDIATE"],
        &["BEGIN", "IMMEDIATE", "TRANSACTION"],
        &["BEGIN", "EXCLUSIVE"],
        &["BEGIN", "EXCLUSIVE", "TRANSACTION"],
        &["COMMIT"],
        &["COMMIT", "TRANSACTION"],
        &["END"],
        &["END", "TRANSACTION"],
        &["ROLLBACK"],
        &["ROLLBACK", "TRANSACTION"],
        &["ROLLBACK", "TO"],
        &["ROLLBACK", "TO", "SAVEPOINT"],
        &["SAVEPOINT"],
        &["RELEASE"],
        &["RELEASE", "SAVEPOINT"],
    ],
    redact_batch_terminator: None,
    redact_implicit_boundary_words: &[],
    redact_implicit_boundary_exceptions: &[],
    redact_cut_clauses: &[culprit_model::dialect::RedactCutClause::any_depth(&["PASSWORD"])],
    redact_external_relation_functions: &["load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"],
    redact_parameter_markers: &["?", "$N", "@name", ":name"],
    redact_pattern_operators: &["LIKE"],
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

    #[test]
    fn a_definition_shows_its_name_and_hides_its_body() {
        for (sql, shown) in [
            (
                "CREATE TEMP TRIGGER IF NOT EXISTS audit AFTER INSERT ON orders BEGIN SELECT 'secret', 7",
                "CREATE TEMP TRIGGER IF NOT EXISTS audit AFTER INSERT ON orders …",
            ),
            ("CREATE VIEW v AS SELECT 7", "CREATE VIEW v AS SELECT ?"),
            ("DROP TRIGGER audit", "DROP TRIGGER audit"),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, &GRAMMAR), shown);
        }
    }
    use culprit_model::dialect::Online;

    #[test]
    fn a_statement_about_a_transaction_keeps_its_keywords_and_hides_every_value() {
        for (sql, shown) in [
            ("COMMIT", "COMMIT"),
            ("begin immediate;", "BEGIN IMMEDIATE;"),
            ("BEGIN EXCLUSIVE TRANSACTION", "BEGIN EXCLUSIVE TRANSACTION"),
            ("END TRANSACTION", "END TRANSACTION"),
            ("SAVEPOINT 'order-4711'", "SAVEPOINT …"),
            ("ROLLBACK TO SAVEPOINT order_4711", "ROLLBACK TO SAVEPOINT …"),
            ("RELEASE SAVEPOINT order_4711", "RELEASE SAVEPOINT …"),
            ("COMMIT /* secret */ TRANSACTION", "COMMIT TRANSACTION …"),
            (
                "BEGIN; PRAGMA user_version = 4711; UPDATE t SET n = 4711; COMMIT",
                "BEGIN; PRAGMA …; UPDATE t SET n = ?; COMMIT",
            ),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, &GRAMMAR), shown);
        }
    }

    #[test]
    fn index_ddl_places_the_schema_on_the_index_name() {
        use culprit_model::{AdviceDisclosure, AdviceIndexKeys, AdviceRelation, AdviceSql, NewIndexSpec};
        let granted =
            |sql: Option<AdviceSql>| sql.unwrap().render(AdviceDisclosure::Granted, &Sqlite, &GRAMMAR).unwrap();
        let index = NewIndexSpec {
            target: AdviceRelation::Qualified { schema: "archive", table: "stock" },
            unique: false,
            name: "ix\"stock",
            keys: AdviceIndexKeys::Catalog(&["sku DESC".into()]),
            include: &["payload".into()],
            filter: Some("active = 1"),
            online: Online::Yes,
            parts: &[],
        };
        assert_eq!(
            granted(Sqlite.create_index_advice(&index)),
            "CREATE INDEX IF NOT EXISTS \"archive\".\"ix\"\"stock\"\n    ON \"stock\" (\"sku\" DESC)\n    WHERE active = 1;\n-- SQLite builds an index under the database's write lock: writers wait until it finishes.",
        );
        assert_eq!(granted(Sqlite.refresh_statistics_advice(index.target)), "ANALYZE \"archive\".\"stock\";");
    }

    #[test]
    fn a_statement_on_an_attached_database_is_not_rewritten_without_its_schema() {
        let unqualified =
            NewIndex { target: "stock", table_schema: "archive", name: "ix_stock", keys: &["sku"], online: Online::No };
        assert_eq!(Sqlite.create_index_with_keys(&unqualified), None);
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

    #[test]
    fn create_index_advice_refuses_empty_interior_and_trailing_relation_components() {
        use culprit_model::{AdviceDisclosure, AdviceRelation, NewIndexSpec};

        let keys = vec!["id".to_string()];
        for invalid_parts in [&["secret_db", "", "orders"][..], &["secret_db", ""][..], &["", "", "orders"][..]] {
            let spec = NewIndexSpec {
                target: AdviceRelation::Parts(invalid_parts),
                unique: false,
                name: "ix_orders",
                keys: culprit_model::AdviceIndexKeys::Catalog(&keys),
                include: &[],
                filter: None,
                online: Online::No,
                parts: &[],
            };
            let advice = Sqlite.create_index_advice(&spec).unwrap();
            assert!(advice.render(AdviceDisclosure::Granted, &Sqlite, &GRAMMAR).is_err());
            assert!(advice.render(AdviceDisclosure::Redacted, &Sqlite, &GRAMMAR).is_err());
            assert!(advice.redact(AdviceDisclosure::Redacted, &Sqlite, &GRAMMAR).is_err());
        }

        // Absent optional schema (`["", "orders"]`) still succeeds cleanly.
        let valid = Sqlite
            .create_index_advice(&NewIndexSpec {
                target: AdviceRelation::Parts(&["", "orders"]),
                unique: false,
                name: "ix_orders",
                keys: culprit_model::AdviceIndexKeys::Catalog(&keys),
                include: &[],
                filter: None,
                online: Online::No,
                parts: &[],
            })
            .unwrap();
        let rendered = valid.render(AdviceDisclosure::Redacted, &Sqlite, &GRAMMAR).unwrap();
        assert!(
            rendered.starts_with("CREATE INDEX IF NOT EXISTS \"ix_orders\"\n    ON \"orders\" (\"id\")"),
            "{rendered}"
        );
    }
}
