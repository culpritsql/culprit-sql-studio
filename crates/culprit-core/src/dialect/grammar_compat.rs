//! Compatibility data for the closed engine selector in stage 2a. The profile switch moves these rows to their owners.

use super::grammar::{
    Backslash::{Escapes, Literal},
    CompilationDirective, DashCommentRule,
    DoubleQuote::{Identifier, String as StringQuote},
    GrammarProfile, IdentifierQuote, ImplicitStatementBoundary, PredicateCase, PreviewLimit, ReadSafetyProfile,
    SettingTextLiteral, SqlMode, SqlToken as Token,
};
#[cfg(feature = "telemetry")]
use super::{CreateIndexGrammar, MaintenanceGrammar, MaintenanceKind};
use crate::{Engine, SqlSyntax, catalog_key, engines::pg_identifiers};

struct Compatibility {
    grammar: GrammarProfile,
    read_safety: ReadSafetyProfile,
    character_types_share_fk_text_family: bool,
    explain_aggregate_run_variation: bool,
    compilation_recheck_directive: Option<CompilationDirective>,
    retains_statement_family_entries: bool,
    unqualified_monitoring_relations: &'static [&'static str],
    nested_loop_conditions_support_cross_join_inference: bool,
    redact_database_qualifiers: bool,
    preserve_subplan_references: bool,
    redact_function_to_two_parts: bool,
    redact_parameter_type_schema: bool,
    redact_xml_plan: bool,
}

const COMPILE_DIRECTIVE: CompilationDirective = CompilationDirective { clause: "option", word: "recompile" };

fn no_side_effect_family(_: &str) -> bool {
    false
}

fn postgres_side_effect_family(n: &str) -> bool {
    (n.starts_with("pg_") && n.contains("reset"))
                || n.contains("replication_slot")
                || n.starts_with("pg_replication_origin")
                // pg_wal_replay_pause and friends act; pg_wal_lsn_diff only subtracts (replication-lag queries use it).
                || (["pg_backup_", "pg_start_backup", "pg_stop_backup", "pg_wal_", "pg_switch_", "pg_log_"]
                    .iter()
                    .any(|p| n.starts_with(p))
                    && n != "pg_wal_lsn_diff")
                || ["pg_create_", "pg_drop_", "pg_copy_", "pg_file_", "pg_read_", "pg_ls_", "pg_import_"]
                    .iter()
                    .any(|p| n.starts_with(p))
                || n.starts_with("pg_terminate_")
                || n.starts_with("pg_cancel_")
                || n.starts_with("pg_promote")
                // Functions that run SQL passed as a string: anything blocked could hide inside the literal.
                || n.starts_with("crosstab")
                || n.ends_with("_exec")
                || n.starts_with("dblink")
                || n.starts_with("query_to_")
                || n.starts_with("lo_")
}

fn mysql_side_effect_family(n: &str) -> bool {
    matches!(n, "setval" | "nextval" | "lastval" | "sleep" | "benchmark")
        || n.ends_with("_lock")
        || n.starts_with("release_")
}

fn mssql_side_effect_family(n: &str) -> bool {
    n.starts_with("open") && matches!(n, "openrowset" | "opendatasource" | "openquery" | "openxml")
}

const MONITORING_RELATIONS: &[&str] = &[
    "pg_class",
    "pg_attribute",
    "pg_namespace",
    "pg_index",
    "pg_constraint",
    "pg_type",
    "pg_proc",
    "pg_database",
    "pg_settings",
    "pg_roles",
    "pg_extension",
];

impl Engine {
    fn compatibility(self) -> &'static Compatibility {
        match self {
            Self::Mssql => &Compatibility {
                grammar: GrammarProfile {
                    strict_identifier_quote: IdentifierQuote::BracketDoubling,
                    modes: &[
                        SqlMode { backslash: Literal, double_quote: Identifier },
                        SqlMode { backslash: Literal, double_quote: StringQuote },
                    ],
                    default_double_quote: Identifier,
                    default_string_backslash_escapes: false,
                    ansi_quotes_sql_mode: false,
                    accept_bracket_identifiers: true,
                    accept_backtick_identifiers: false,
                    unambiguous_double_quoted_identifiers: false,
                    backtick_identifier_backslash_escapes: false,
                    double_quoted_identifier_backslash_escapes: false,
                    reject_identifier_backslashes_for_catalog_lookup: false,
                    lowercase_bare_catalog_identifiers: false,
                    catalog_identifier_case_may_be_ambiguous: true,
                    statement_word_extra_start: b"@",
                    statement_word_extra_continue: b"@#",
                    predicate_case: PredicateCase::Preserve,
                    bare_predicate_keywords: &[
                        "and", "or", "not", "is", "null", "in", "like", "between", "case", "when", "then", "else",
                        "end", "as", "collate", "exists", "distinct", "from",
                    ],
                    reserved_identifiers: &[],
                    dollar_quoted_strings: false,
                    e_prefixed_string_escapes: false,
                    hash_line_comments: false,
                    read_dash_comment: DashCommentRule::Always,
                    span_dash_comment: DashCommentRule::Always,
                    nested_block_comments: true,
                    executable_comments: false,
                    unclosed_quote_after_separator_is_error: false,
                    fingerprint_named_parameters: b"@",
                    fingerprint_dollar_number_parameters: true,
                    fingerprint_fold_unary_sign: true,
                    fingerprint_interval_unit_prefix: None,
                    insert_format_has_raw_payload: false,
                    setting_text_literal: SettingTextLiteral::UnicodePrefix,
                    preview_limit: PreviewLimit::Top,
                    limit_offset_comma: false,
                    counter_update_last_insert_id: false,
                    implicit_statement_boundary: Some(ImplicitStatementBoundary {
                        second_statement: mssql_second_statement,
                        error_hint: catalog_key!("core.sql.mssql_second_statement_hint"),
                    }),
                    #[cfg(feature = "telemetry")]
                    maintenance: MaintenanceGrammar {
                        classify_non_create: maintenance::mssql,
                        create_index: Some(CreateIndexGrammar {
                            modifiers: &["UNIQUE", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE", "SPATIAL"],
                            or_replace: false,
                            concurrently: false,
                            if_not_exists: false,
                            omitted_name: false,
                            using_before_on: false,
                            only_after_on: false,
                        }),
                    },
                },
                read_safety: ReadSafetyProfile {
                    mutating_function: |name| Self::Mssql.spec().mutating_function(name),
                    read_starts: &["SELECT", "WITH"],
                    side_effect_functions: &["openrowset", "opendatasource", "openquery"],
                    side_effect_family: mssql_side_effect_family,
                    deny_advisory_function_names: false,
                    deny_explain_pragma: false,
                    deny_next_value_for: true,
                },
                character_types_share_fk_text_family: false,
                explain_aggregate_run_variation: false,
                compilation_recheck_directive: Some(COMPILE_DIRECTIVE),
                retains_statement_family_entries: false,
                unqualified_monitoring_relations: &[],
                nested_loop_conditions_support_cross_join_inference: false,
                redact_database_qualifiers: true,
                preserve_subplan_references: false,
                redact_function_to_two_parts: true,
                redact_parameter_type_schema: true,
                redact_xml_plan: true,
            },
            Self::Postgres => &Compatibility {
                grammar: GrammarProfile {
                    strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
                    modes: &[
                        SqlMode { backslash: Escapes, double_quote: Identifier },
                        SqlMode { backslash: Literal, double_quote: Identifier },
                    ],
                    default_double_quote: Identifier,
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
                    statement_word_extra_start: b"",
                    statement_word_extra_continue: b"",
                    predicate_case: PredicateCase::FoldAll,
                    bare_predicate_keywords: &[],
                    reserved_identifiers: pg_identifiers::POSTGRES,
                    dollar_quoted_strings: true,
                    e_prefixed_string_escapes: true,
                    hash_line_comments: false,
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
                    counter_update_last_insert_id: false,
                    implicit_statement_boundary: None,
                    #[cfg(feature = "telemetry")]
                    maintenance: MaintenanceGrammar {
                        classify_non_create: maintenance::postgres,
                        create_index: Some(CreateIndexGrammar {
                            modifiers: &["UNIQUE"],
                            or_replace: false,
                            concurrently: true,
                            if_not_exists: true,
                            omitted_name: true,
                            using_before_on: false,
                            only_after_on: true,
                        }),
                    },
                },
                read_safety: ReadSafetyProfile {
                    mutating_function: |name| Self::Postgres.spec().mutating_function(name),
                    read_starts: &["SELECT", "WITH", "TABLE", "VALUES", "SHOW", "EXPLAIN"],
                    side_effect_functions: &[
                        "pg_terminate_backend",
                        "pg_cancel_backend",
                        "set_config",
                        "pg_reload_conf",
                        "pg_rotate_logfile",
                        "pg_switch_wal",
                        "pg_create_restore_point",
                        "pg_promote",
                        "pg_logical_emit_message",
                        "pg_notify",
                        "pg_read_file",
                        "pg_read_binary_file",
                        "pg_ls_dir",
                        "pg_file_write",
                        "nextval",
                        "setval",
                        "query_to_xml",
                        "query_to_xml_and_xmlschema",
                        "query_to_xmlschema",
                        "dblink",
                        "dblink_exec",
                        "lo_import",
                        "lo_export",
                        "lo_unlink",
                        "lo_create",
                        "lo_from_bytea",
                        "lo_put",
                    ],
                    side_effect_family: postgres_side_effect_family,
                    deny_advisory_function_names: true,
                    deny_explain_pragma: false,
                    deny_next_value_for: false,
                },
                character_types_share_fk_text_family: true,
                explain_aggregate_run_variation: true,
                compilation_recheck_directive: None,
                retains_statement_family_entries: true,
                unqualified_monitoring_relations: MONITORING_RELATIONS,
                nested_loop_conditions_support_cross_join_inference: true,
                redact_database_qualifiers: false,
                preserve_subplan_references: true,
                redact_function_to_two_parts: false,
                redact_parameter_type_schema: false,
                redact_xml_plan: false,
            },
            Self::Yugabyte => &Compatibility {
                grammar: GrammarProfile {
                    strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
                    modes: &[
                        SqlMode { backslash: Escapes, double_quote: Identifier },
                        SqlMode { backslash: Literal, double_quote: Identifier },
                    ],
                    default_double_quote: Identifier,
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
                    statement_word_extra_start: b"",
                    statement_word_extra_continue: b"",
                    predicate_case: PredicateCase::FoldAll,
                    bare_predicate_keywords: &[],
                    reserved_identifiers: pg_identifiers::YSQL,
                    dollar_quoted_strings: true,
                    e_prefixed_string_escapes: true,
                    hash_line_comments: false,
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
                    counter_update_last_insert_id: false,
                    implicit_statement_boundary: None,
                    #[cfg(feature = "telemetry")]
                    maintenance: MaintenanceGrammar {
                        classify_non_create: maintenance::postgres,
                        create_index: Some(CreateIndexGrammar {
                            modifiers: &["UNIQUE"],
                            or_replace: false,
                            concurrently: true,
                            if_not_exists: true,
                            omitted_name: true,
                            using_before_on: false,
                            only_after_on: true,
                        }),
                    },
                },
                read_safety: ReadSafetyProfile {
                    mutating_function: |name| Self::Yugabyte.spec().mutating_function(name),
                    read_starts: &["SELECT", "WITH", "TABLE", "VALUES", "SHOW", "EXPLAIN"],
                    side_effect_functions: &[
                        "pg_terminate_backend",
                        "pg_cancel_backend",
                        "set_config",
                        "pg_reload_conf",
                        "pg_rotate_logfile",
                        "pg_switch_wal",
                        "pg_create_restore_point",
                        "pg_promote",
                        "pg_logical_emit_message",
                        "pg_notify",
                        "pg_read_file",
                        "pg_read_binary_file",
                        "pg_ls_dir",
                        "pg_file_write",
                        "nextval",
                        "setval",
                        "query_to_xml",
                        "query_to_xml_and_xmlschema",
                        "query_to_xmlschema",
                        "dblink",
                        "dblink_exec",
                        "lo_import",
                        "lo_export",
                        "lo_unlink",
                        "lo_create",
                        "lo_from_bytea",
                        "lo_put",
                    ],
                    side_effect_family: postgres_side_effect_family,
                    deny_advisory_function_names: true,
                    deny_explain_pragma: false,
                    deny_next_value_for: false,
                },
                character_types_share_fk_text_family: true,
                explain_aggregate_run_variation: true,
                compilation_recheck_directive: None,
                retains_statement_family_entries: true,
                unqualified_monitoring_relations: MONITORING_RELATIONS,
                nested_loop_conditions_support_cross_join_inference: true,
                redact_database_qualifiers: false,
                preserve_subplan_references: true,
                redact_function_to_two_parts: false,
                redact_parameter_type_schema: false,
                redact_xml_plan: false,
            },
            Self::Mysql => &Compatibility {
                grammar: GrammarProfile {
                    strict_identifier_quote: IdentifierQuote::BacktickDoubling,
                    modes: &[
                        SqlMode { backslash: Escapes, double_quote: StringQuote },
                        SqlMode { backslash: Literal, double_quote: StringQuote },
                        SqlMode { backslash: Escapes, double_quote: Identifier },
                        SqlMode { backslash: Literal, double_quote: Identifier },
                    ],
                    default_double_quote: StringQuote,
                    default_string_backslash_escapes: true,
                    ansi_quotes_sql_mode: true,
                    accept_bracket_identifiers: false,
                    accept_backtick_identifiers: true,
                    unambiguous_double_quoted_identifiers: false,
                    backtick_identifier_backslash_escapes: false,
                    double_quoted_identifier_backslash_escapes: false,
                    reject_identifier_backslashes_for_catalog_lookup: false,
                    lowercase_bare_catalog_identifiers: false,
                    catalog_identifier_case_may_be_ambiguous: true,
                    statement_word_extra_start: b"@",
                    statement_word_extra_continue: b"@#",
                    predicate_case: PredicateCase::FoldOnlyUnqualified,
                    bare_predicate_keywords: &[],
                    reserved_identifiers: &[],
                    dollar_quoted_strings: false,
                    e_prefixed_string_escapes: false,
                    hash_line_comments: true,
                    read_dash_comment: DashCommentRule::AsciiSpaceOrControlOrEof,
                    span_dash_comment: DashCommentRule::UnicodeWhitespaceOrEof,
                    nested_block_comments: false,
                    executable_comments: true,
                    unclosed_quote_after_separator_is_error: true,
                    fingerprint_named_parameters: b"",
                    fingerprint_dollar_number_parameters: false,
                    fingerprint_fold_unary_sign: false,
                    fingerprint_interval_unit_prefix: Some("sql_tsi_"),
                    insert_format_has_raw_payload: false,
                    setting_text_literal: SettingTextLiteral::HexOnUnsafeBytes,
                    preview_limit: PreviewLimit::TrailingLimit,
                    limit_offset_comma: true,
                    counter_update_last_insert_id: true,
                    implicit_statement_boundary: None,
                    #[cfg(feature = "telemetry")]
                    maintenance: MaintenanceGrammar {
                        classify_non_create: maintenance::mysql,
                        create_index: Some(CreateIndexGrammar {
                            modifiers: &["UNIQUE", "SPATIAL", "FULLTEXT"],
                            or_replace: true,
                            concurrently: false,
                            if_not_exists: true,
                            omitted_name: false,
                            using_before_on: true,
                            only_after_on: false,
                        }),
                    },
                },
                read_safety: ReadSafetyProfile {
                    mutating_function: |name| Self::Mysql.spec().mutating_function(name),
                    read_starts: &["SELECT", "WITH", "TABLE", "VALUES", "SHOW", "EXPLAIN", "DESCRIBE", "DESC"],
                    side_effect_functions: &[
                        "get_lock",
                        "release_lock",
                        "release_all_locks",
                        "load_file",
                        "master_pos_wait",
                        "source_pos_wait",
                    ],
                    side_effect_family: mysql_side_effect_family,
                    deny_advisory_function_names: false,
                    deny_explain_pragma: false,
                    deny_next_value_for: true,
                },
                character_types_share_fk_text_family: false,
                explain_aggregate_run_variation: false,
                compilation_recheck_directive: None,
                retains_statement_family_entries: false,
                unqualified_monitoring_relations: &[],
                nested_loop_conditions_support_cross_join_inference: false,
                redact_database_qualifiers: false,
                preserve_subplan_references: false,
                redact_function_to_two_parts: false,
                redact_parameter_type_schema: false,
                redact_xml_plan: false,
            },
            Self::Sqlite => &Compatibility {
                grammar: GrammarProfile {
                    strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
                    modes: &[
                        SqlMode { backslash: Literal, double_quote: Identifier },
                        SqlMode { backslash: Literal, double_quote: StringQuote },
                    ],
                    default_double_quote: Identifier,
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
                    statement_word_extra_start: b"@",
                    statement_word_extra_continue: b"@#",
                    predicate_case: PredicateCase::FoldAll,
                    bare_predicate_keywords: &[],
                    reserved_identifiers: &[],
                    dollar_quoted_strings: false,
                    e_prefixed_string_escapes: false,
                    hash_line_comments: false,
                    read_dash_comment: DashCommentRule::Always,
                    span_dash_comment: DashCommentRule::Always,
                    nested_block_comments: true,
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
                    #[cfg(feature = "telemetry")]
                    maintenance: MaintenanceGrammar {
                        classify_non_create: maintenance::sqlite,
                        create_index: Some(CreateIndexGrammar {
                            modifiers: &["UNIQUE"],
                            or_replace: false,
                            concurrently: false,
                            if_not_exists: true,
                            omitted_name: false,
                            using_before_on: false,
                            only_after_on: false,
                        }),
                    },
                },
                read_safety: ReadSafetyProfile {
                    mutating_function: |name| Self::Sqlite.spec().mutating_function(name),
                    read_starts: &["SELECT", "WITH", "VALUES", "EXPLAIN"],
                    side_effect_functions: &["load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"],
                    side_effect_family: no_side_effect_family,
                    deny_advisory_function_names: false,
                    deny_explain_pragma: true,
                    deny_next_value_for: true,
                },
                character_types_share_fk_text_family: false,
                explain_aggregate_run_variation: false,
                compilation_recheck_directive: None,
                retains_statement_family_entries: false,
                unqualified_monitoring_relations: &[],
                nested_loop_conditions_support_cross_join_inference: false,
                redact_database_qualifiers: false,
                preserve_subplan_references: false,
                redact_function_to_two_parts: false,
                redact_parameter_type_schema: false,
                redact_xml_plan: false,
            },
            Self::Clickhouse => &Compatibility {
                grammar: GrammarProfile {
                    strict_identifier_quote: IdentifierQuote::BacktickBackslash,
                    modes: &[SqlMode { backslash: Escapes, double_quote: Identifier }],
                    default_double_quote: Identifier,
                    default_string_backslash_escapes: true,
                    ansi_quotes_sql_mode: false,
                    accept_bracket_identifiers: false,
                    accept_backtick_identifiers: true,
                    unambiguous_double_quoted_identifiers: true,
                    backtick_identifier_backslash_escapes: true,
                    double_quoted_identifier_backslash_escapes: true,
                    reject_identifier_backslashes_for_catalog_lookup: true,
                    lowercase_bare_catalog_identifiers: false,
                    catalog_identifier_case_may_be_ambiguous: false,
                    statement_word_extra_start: b"@",
                    statement_word_extra_continue: b"@#",
                    predicate_case: PredicateCase::Preserve,
                    bare_predicate_keywords: &[],
                    reserved_identifiers: &[],
                    dollar_quoted_strings: true,
                    e_prefixed_string_escapes: false,
                    hash_line_comments: true,
                    read_dash_comment: DashCommentRule::Always,
                    span_dash_comment: DashCommentRule::Always,
                    nested_block_comments: true,
                    executable_comments: false,
                    unclosed_quote_after_separator_is_error: false,
                    fingerprint_named_parameters: b"",
                    fingerprint_dollar_number_parameters: true,
                    fingerprint_fold_unary_sign: true,
                    fingerprint_interval_unit_prefix: None,
                    insert_format_has_raw_payload: true,
                    setting_text_literal: SettingTextLiteral::EscapedBackslash,
                    preview_limit: PreviewLimit::TrailingLimit,
                    limit_offset_comma: false,
                    counter_update_last_insert_id: false,
                    implicit_statement_boundary: None,
                    #[cfg(feature = "telemetry")]
                    maintenance: MaintenanceGrammar {
                        classify_non_create: maintenance::clickhouse,
                        create_index: None,
                    },
                },
                read_safety: ReadSafetyProfile {
                    mutating_function: |name| Self::Clickhouse.spec().mutating_function(name),
                    read_starts: &["SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"],
                    side_effect_functions: &["file", "url", "remote", "remotesecure", "executable", "input"],
                    side_effect_family: no_side_effect_family,
                    deny_advisory_function_names: false,
                    deny_explain_pragma: false,
                    deny_next_value_for: true,
                },
                character_types_share_fk_text_family: false,
                explain_aggregate_run_variation: false,
                compilation_recheck_directive: None,
                retains_statement_family_entries: false,
                unqualified_monitoring_relations: &[],
                nested_loop_conditions_support_cross_join_inference: false,
                redact_database_qualifiers: false,
                preserve_subplan_references: false,
                redact_function_to_two_parts: false,
                redact_parameter_type_schema: false,
                redact_xml_plan: false,
            },
        }
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        &self.compatibility().grammar
    }

    pub(crate) fn read_safety(self) -> &'static ReadSafetyProfile {
        &self.compatibility().read_safety
    }

    pub fn compilation_recheck_directive(self) -> Option<&'static CompilationDirective> {
        self.compatibility().compilation_recheck_directive.as_ref()
    }

    pub fn character_types_share_fk_text_family(self) -> bool {
        self.compatibility().character_types_share_fk_text_family
    }

    pub fn explain_aggregate_run_variation(self) -> bool {
        self.compatibility().explain_aggregate_run_variation
    }

    pub fn retains_statement_family_entries(self) -> bool {
        self.compatibility().retains_statement_family_entries
    }

    pub fn unqualified_monitoring_relations(self) -> &'static [&'static str] {
        self.compatibility().unqualified_monitoring_relations
    }

    pub fn nested_loop_conditions_support_cross_join_inference(self) -> bool {
        self.compatibility().nested_loop_conditions_support_cross_join_inference
    }

    pub(crate) fn redact_database_qualifiers(self) -> bool {
        self.compatibility().redact_database_qualifiers
    }

    pub(crate) fn preserve_subplan_references(self) -> bool {
        self.compatibility().preserve_subplan_references
    }

    pub(crate) fn redact_function_to_two_parts(self) -> bool {
        self.compatibility().redact_function_to_two_parts
    }

    pub(crate) fn redact_parameter_type_schema(self) -> bool {
        self.compatibility().redact_parameter_type_schema
    }

    pub(crate) fn redact_xml_plan(self) -> bool {
        self.compatibility().redact_xml_plan
    }
}

pub(crate) fn native_filter_grammar() -> &'static GrammarProfile {
    for_syntax(SqlSyntax::Mssql)
}

pub(crate) fn compilation_directive_grammar() -> (&'static GrammarProfile, &'static CompilationDirective) {
    (native_filter_grammar(), &COMPILE_DIRECTIVE)
}

// The two legacy owner entry points keep their private scope until the profile switch.
pub(crate) fn for_syntax(syntax: SqlSyntax) -> &'static GrammarProfile {
    use Engine::{Clickhouse, Mssql, Mysql, Postgres, Sqlite};
    let engine = match syntax {
        SqlSyntax::Clickhouse => Clickhouse,
        SqlSyntax::Mssql => Mssql,
        SqlSyntax::Mysql => Mysql,
        SqlSyntax::Postgres => Postgres,
        SqlSyntax::Sqlite => Sqlite,
    };
    engine.grammar()
}

/// Keywords that can only start a T-SQL statement: at the top level after the first word they begin a second one.
const MSSQL_STATEMENTS: &[&str] = &[
    "EXEC",
    "EXECUTE",
    "COMMIT",
    "ROLLBACK",
    "BEGIN",
    "SAVE",
    "GRANT",
    "REVOKE",
    "DENY",
    "DBCC",
    "KILL",
    "SHUTDOWN",
    "BACKUP",
    "RESTORE",
    "USE",
    "DECLARE",
    "WAITFOR",
    "RAISERROR",
    "THROW",
    "PRINT",
    "GO",
    "CHECKPOINT",
    "RECONFIGURE",
    "DEALLOCATE",
    "WHILE",
    "RETURN",
    "GOTO",
    "TRUNCATE",
    "CREATE",
    "ALTER",
    "DROP",
    "IF",
    "SET",
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "WITH",
    "OPEN",
    "CLOSE",
    "BULK",
    "SETUSER",
    "REVERT",
    "ENABLE",
    "DISABLE",
    "RECEIVE",
    "SEND",
    "MOVE",
    "GET",
    "UPDATETEXT",
    "WRITETEXT",
    "READTEXT",
    "FETCH",
    "BREAK",
    "CONTINUE",
    "LINENO",
    "END",
    "ADD",
];

#[cfg(test)]
pub(crate) fn mssql_statement_keywords() -> &'static [&'static str] {
    MSSQL_STATEMENTS
}

/// The keyword that starts a second statement in one T-SQL text, if any. Conservative: a word SQL Server might read
/// as a new statement counts unless the first statement's grammar clearly allows it there (UNION SELECT, a CTE's main
/// query, MERGE's THEN UPDATE, ALTER TABLE … DROP COLUMN, DROP … IF EXISTS, a table hint's WITH (…)).
fn mssql_second_statement<'a>(tokens: &[Token<'a>]) -> Option<&'a str> {
    second_statement_at(tokens, 0)
}

/// IFs nested deeper than this count as more than one statement: the check recurses once per IF, and text from an
/// editor or an agent can nest them without end.
const MAX_IF_NESTING: u8 = 8;

fn second_statement_at<'a>(tokens: &[Token<'a>], nesting: u8) -> Option<&'a str> {
    // Query Store's parameterized text starts with the parameter declarations: `(@P1 nvarchar(4000))SELECT …`.
    let tokens = match tokens {
        [Token::Punct('('), Token::Word(w), ..] if w.starts_with('@') => {
            let mut depth = 0i32;
            let close = tokens.iter().position(|t| {
                match t {
                    Token::Punct('(') => depth += 1,
                    Token::Punct(')') => depth -= 1,
                    _ => {}
                }
                depth == 0
            });
            match close {
                Some(at) => &tokens[at + 1..],
                None => tokens,
            }
        }
        _ => tokens,
    };
    let upper = |t: &Token| match t {
        Token::Word(w) => Some(w.to_ascii_uppercase()),
        _ => None,
    };
    let first = tokens.iter().find_map(upper)?;
    let words: Vec<String> = tokens.iter().filter_map(upper).collect();
    // A module body (procedure, function, trigger) is a batch of its own: Culprit never runs one as a read, and a
    // production change asks first with the full text shown.
    let module = |w: &str| matches!(w, "PROC" | "PROCEDURE" | "FUNCTION" | "TRIGGER");
    if (first == "CREATE" || first == "ALTER") && words.iter().take(4).any(|w| module(w)) {
        return None;
    }
    // The main query a statement may still introduce: a CTE's or INSERT's SELECT (or a CTE's DML), one each.
    let mut main_query = matches!(first.as_str(), "WITH" | "INSERT");
    // The statement a CTE introduces (`WITH c AS (…) UPDATE …`): its clauses are read as that statement's.
    let mut cte_main: Option<String> = None;
    // An UPDATE (a statement's, or a MERGE's `THEN UPDATE`) whose SET clause hasn't come yet. That SET is
    // the UPDATE's; any other SET starts a statement (`UPDATE t SET x = 1 SET NOCOUNT ON` is two).
    let mut update_awaits_set = first == "UPDATE";
    let mut depth = 0i32;
    let mut seen_first = false;
    let mut previous: Option<String> = None;
    let mut seen_select = false;
    // GRANT/REVOKE/DENY name permissions (SELECT, EXECUTE, ALTER…) before ON or TO: words, not statements.
    let mut permissions = matches!(first.as_str(), "GRANT" | "REVOKE" | "DENY");
    for (i, token) in tokens.iter().enumerate() {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => depth = (depth - 1).max(0),
            _ => {}
        }
        let Token::Word(raw) = token else {
            if !matches!(token, Token::Punct(_)) {
                previous = None;
            }
            continue;
        };
        let word = raw.to_ascii_uppercase();
        if permissions {
            if matches!(word.as_str(), "ON" | "TO" | "FROM") {
                permissions = false;
            }
            previous = Some(word);
            seen_first = true;
            continue;
        }
        if !seen_first {
            seen_first = true;
            previous = Some(word);
            continue;
        }
        // `t.exec`, `[t].exec`, `@begin`, `#tmp` and the like are names. A number before the dot is not: SQL Server reads
        // `1.EXEC` as the literal `1.` and then a new statement, and `1e.EXEC` likewise.
        let digit = |t: Option<&Token>| matches!(t, Some(Token::Punct(c)) if c.is_ascii_digit());
        let qualified = i >= 2
            && matches!(tokens[i - 1], Token::Punct('.'))
            && match tokens[i - 2] {
                Token::Quoted(..) => true,
                Token::Word(w) => {
                    w.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '#' || c == '@')
                        && !digit(i.checked_sub(3).and_then(|k| tokens.get(k)))
                }
                _ => false,
            };
        let next_word = tokens.get(i + 1).and_then(upper);
        let next_is_paren = matches!(tokens.get(i + 1), Some(Token::Punct('(')));
        let prev = previous.clone().unwrap_or_default();
        let starts = depth <= 0
            && !qualified
            && !raw.starts_with(['@', '#'])
            && MSSQL_STATEMENTS.contains(&word.as_str())
            && match word.as_str() {
                "SELECT" => {
                    let set_op = matches!(prev.as_str(), "UNION" | "EXCEPT" | "INTERSECT" | "ALL");
                    let allowed = set_op || (main_query && !seen_select);
                    if allowed && !set_op {
                        main_query = false;
                        if first == "WITH" {
                            cte_main = Some(word.clone());
                        }
                    }
                    !allowed
                }
                "INSERT" | "UPDATE" | "DELETE" | "MERGE" => {
                    let merge_action = (first == "MERGE" || cte_main.as_deref() == Some("MERGE")) && prev == "THEN";
                    let join_hint = word == "MERGE" && next_word.as_deref() == Some("JOIN");
                    let cte_dml = first == "WITH" && main_query && !seen_select;
                    if cte_dml {
                        main_query = false;
                        cte_main = Some(word.clone());
                    }
                    if word == "UPDATE" && (merge_action || cte_dml) {
                        update_awaits_set = true;
                    }
                    !(merge_action || join_hint || cte_dml)
                }
                // Table hints and options: WITH (NOLOCK), WITH TIES, WITH CHECK, WITH GRANT OPTION…; a CTE is `WITH x AS (`.
                "WITH" => {
                    matches!(tokens.get(i + 1), Some(Token::Word(_)) | Some(Token::Quoted(..)))
                        && tokens.get(i + 2).and_then(upper).as_deref() == Some("AS")
                }
                // UPDATE … SET is a clause, after a CTE too (`WITH c AS (…) UPDATE c SET …`).
                "SET" if update_awaits_set => {
                    update_awaits_set = false;
                    false
                }
                "SET" => {
                    let statement =
                        if first == "WITH" { cte_main.as_deref().unwrap_or("WITH") } else { first.as_str() };
                    matches!(
                        statement,
                        "SELECT" | "WITH" | "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "DROP" | "CREATE" | "TRUNCATE"
                    )
                }
                "DROP" => first != "ALTER",
                "ALTER" => !(first == "CREATE" && prev == "OR"),
                "IF" => !(prev == "DROP" || matches!(next_word.as_deref(), Some("EXISTS") | Some("NOT"))),
                "ROLLBACK" | "GRANT" | "REVOKE" | "DENY" => prev != "WITH",
                "EXEC" | "EXECUTE" => !(first == "INSERT" && !seen_select),
                // `OPEN`/`CLOSE`/`GET`/`MOVE` and friends are only statements when followed by a name, not a call.
                "OPEN" | "CLOSE" | "GET" | "MOVE" | "SEND" | "RECEIVE" | "ENABLE" | "DISABLE" | "BULK" => {
                    !next_is_paren && first != "ALTER"
                }
                // A cursor fetch; in a query it's `OFFSET n ROWS FETCH NEXT m ROWS ONLY`.
                "FETCH" => !matches!(prev.as_str(), "ROW" | "ROWS"),
                // CASE … END is an expression; END CONVERSATION is a statement.
                "END" => next_word.as_deref() == Some("CONVERSATION"),
                // ALTER TABLE … ADD is a clause; ADD SIGNATURE / COUNTERSIGNATURE is a statement.
                "ADD" => matches!(next_word.as_deref(), Some("SIGNATURE") | Some("COUNTERSIGNATURE")),
                _ => true,
            };
        if word == "SELECT" && depth <= 0 {
            seen_select = true;
        }
        // `IF <condition> <statement>` is one statement: the first one after the condition is its body, checked as a
        // statement of its own. An ELSE branch or a BEGIN … END block of several still counts as more than one.
        if starts && first == "IF" {
            if nesting >= MAX_IF_NESTING {
                return Some(raw);
            }
            return second_statement_at(&tokens[i..], nesting + 1);
        }
        if starts {
            return Some(raw);
        }
        previous = Some(word);
    }
    None
}

#[cfg(feature = "telemetry")]
mod maintenance {
    use super::{MaintenanceKind, Token};
    use crate::{
        Result,
        sql::maintenance::{group_end, invalid, name_end, word},
    };

    pub(super) fn clickhouse(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
        Ok((word(tokens, 0, "OPTIMIZE") && word(tokens, 1, "TABLE") && tokens.len() > 2)
            .then_some(MaintenanceKind::TableOptimize))
    }

    pub(super) fn sqlite(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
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

    pub(super) fn mssql(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
        if word(tokens, 0, "ALTER") && word(tokens, 1, "INDEX") {
            let at = name_end(tokens, 2).ok_or_else(invalid)?;
            if !word(tokens, at, "ON") {
                return Err(invalid());
            }
            let at = name_end(tokens, at + 1).ok_or_else(invalid)?;
            return Ok(if word(tokens, at, "REBUILD") {
                Some(MaintenanceKind::IndexRebuild)
            } else if word(tokens, at, "REORGANIZE") {
                Some(MaintenanceKind::IndexReorganize)
            } else {
                None
            });
        }
        if word(tokens, 0, "UPDATE") && word(tokens, 1, "STATISTICS") {
            name_end(tokens, 2).ok_or_else(invalid)?;
            return Ok(Some(MaintenanceKind::Statistics));
        }
        Ok(None)
    }

    pub(super) fn postgres(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
        if word(tokens, 0, "VACUUM") {
            return Ok(Some(MaintenanceKind::Vacuum));
        }
        if word(tokens, 0, "ANALYZE") {
            return Ok(Some(MaintenanceKind::Statistics));
        }
        if word(tokens, 0, "CLUSTER") {
            return cluster(tokens);
        }
        if !word(tokens, 0, "REINDEX") {
            return Ok(None);
        }
        let at = if tokens.get(1) == Some(&Token::Punct('(')) { group_end(tokens, 1).ok_or_else(invalid)? } else { 1 };
        if !["INDEX", "TABLE", "SCHEMA", "DATABASE", "SYSTEM"].iter().any(|kind| word(tokens, at, kind)) {
            return Err(invalid());
        }
        let at = at + 1 + usize::from(word(tokens, at + 1, "CONCURRENTLY"));
        name_end(tokens, at).ok_or_else(invalid)?;
        Ok(Some(MaintenanceKind::IndexReindex))
    }

    fn cluster(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
        let at = if tokens.get(1) == Some(&Token::Punct('(')) {
            group_end(tokens, 1).ok_or_else(invalid)?
        } else {
            1 + usize::from(word(tokens, 1, "VERBOSE"))
        };
        if at != tokens.len() {
            let at = name_end(tokens, at).ok_or_else(invalid)?;
            if word(tokens, at, "USING") {
                name_end(tokens, at + 1).ok_or_else(invalid)?;
            }
        }
        Ok(Some(MaintenanceKind::Cluster))
    }

    pub(super) fn mysql(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
        if word(tokens, 0, "ALTER") && word(tokens, 1, "TABLE") {
            return added_index(tokens);
        }
        let kind = if word(tokens, 0, "OPTIMIZE") {
            MaintenanceKind::TableOptimize
        } else if word(tokens, 0, "REPAIR") {
            MaintenanceKind::TableRepair
        } else if word(tokens, 0, "ANALYZE") {
            MaintenanceKind::Statistics
        } else {
            return Ok(None);
        };
        let at = 1 + usize::from(word(tokens, 1, "NO_WRITE_TO_BINLOG") || word(tokens, 1, "LOCAL"));
        if !word(tokens, at, "TABLE") {
            return Err(invalid());
        }
        name_end(tokens, at + 1).ok_or_else(invalid)?;
        Ok(Some(kind))
    }

    fn added_index(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
        let at = name_end(tokens, 2).ok_or_else(invalid)?;
        if !word(tokens, at, "ADD") {
            return Ok(None);
        }
        let at = at + 1;
        let at = at + usize::from(["UNIQUE", "FULLTEXT", "SPATIAL"].iter().any(|modifier| word(tokens, at, modifier)));
        if !word(tokens, at, "INDEX") && !word(tokens, at, "KEY") {
            return Ok(None);
        }
        let mut at = at + 1;
        if word(tokens, at, "IF") && word(tokens, at + 1, "NOT") && word(tokens, at + 2, "EXISTS") {
            at += 3;
        }
        if tokens.get(at) != Some(&Token::Punct('(')) {
            at = name_end(tokens, at).ok_or_else(invalid)?;
        }
        if word(tokens, at, "USING") {
            at = name_end(tokens, at + 1).ok_or_else(invalid)?;
        }
        group_end(tokens, at).ok_or_else(invalid)?;
        Ok(Some(MaintenanceKind::IndexCreate))
    }
}
