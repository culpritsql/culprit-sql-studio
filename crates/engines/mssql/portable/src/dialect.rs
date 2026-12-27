//! SQL Server's identifier, DDL and token policies.

#[cfg(feature = "native-profile")]
use culprit_model::Result;
use culprit_model::dialect::{
    Backslash::Literal,
    DashCommentRule, Dialect,
    DoubleQuote::{Identifier, String as StringQuote},
    EmptyIdentifier, GrammarProfile, IdentifierQuote, ImplicitStatementBoundary, NewIndex, Online, PredicateCase,
    PreviewLimit, ReadSafetyProfile, SettingTextLiteral, SqlMode, SqlToken as Token,
};
#[cfg(feature = "native-profile")]
use culprit_model::dialect::{
    CreateIndexGrammar, MaintenanceGrammar, MaintenanceKind,
    maintenance::{invalid, name_end, word},
};

pub(super) struct Mssql;

impl culprit_model::plan::PlanExpressions for Mssql {
    fn column_alias_suffix(&self) -> bool {
        true
    }

    fn is_internal_index_build(&self, statement: &str) -> bool {
        let mut words = statement.split_whitespace();
        let (Some("insert"), Some(target)) = (words.next(), words.next()) else { return false };
        target.starts_with('[')
            && !target.bytes().any(|byte| byte.is_ascii_uppercase())
            && words.eq(["select", "*", "from", target])
    }

    fn implicit_conversions<'a>(&self, expression: &'a str) -> Vec<culprit_model::plan::ConversionCall<'a>> {
        crate::plan::implicit_conversions(expression)
    }
}

impl Dialect for Mssql {
    fn online_index_ddl(&self) -> culprit_model::OnlineIndexDdlKind {
        culprit_model::OnlineIndexDdlKind::OnlineOn
    }

    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        if ident.is_empty() {
            return Err(EmptyIdentifier);
        }
        Ok(format!("[{}]", ident.replace(']', "]]")))
    }

    fn quote_event_session(&self, ident: &str) -> culprit_model::Result<String> {
        quote_event_session_identifier(ident)
    }

    fn plan_expressions(&self) -> Option<&dyn culprit_model::plan::PlanExpressions> {
        Some(self)
    }

    fn create_index_with_keys(&self, index: &NewIndex) -> Option<String> {
        let name = self.quote(index.name).ok()?;
        let keys = index.keys.join(", ");
        let mut sql = format!("CREATE NONCLUSTERED INDEX {name}\n    ON {} ({keys})", index.target);
        match index.online {
            Online::Yes => sql.push_str("\n    WITH (ONLINE = ON);"),
            Online::No => sql.push(';'),
            Online::Unknown => sql.push_str(
                ";\n-- Add WITH (ONLINE = ON) on Enterprise or Azure SQL to keep the table available while it builds.",
            ),
        }
        Some(sql)
    }

    fn create_index_advice(&self, index: &culprit_model::NewIndexSpec<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::CREATE_KW);
        if index.unique {
            b.fragment(frag::UNIQUE_KW);
        }
        b.fragment(frag::NONCLUSTERED_INDEX)
            .identifier(index.name, EngineQuote)
            .fragment(frag::ON_NEWLINE)
            .relation(index.target, &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(frag::SPACE_OPEN_PAREN)
            .index_keys(index.keys, false, &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(frag::CLOSE_PAREN)
            .index_include(index.keys, index.include, &frag::ADVICE_SYNTAX, EngineQuote);
        if let Some(filter) = index.filter {
            b.fragment(frag::WHERE_NEWLINE).expression(filter);
        }
        match index.online {
            Online::Yes => b.fragment(frag::WITH_ONLINE_ON),
            Online::No => b.fragment(frag::SEMICOLON),
            Online::Unknown => b.fragment(frag::ONLINE_UNKNOWN_NOTE),
        };
        Some(b.build())
    }

    fn drop_index_advice(&self, schema: &str, table: &str, index: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::DROP_INDEX)
            .identifier(index, EngineQuote)
            .fragment(frag::ON_INLINE)
            .qualified_object(&[schema, table], &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(frag::SEMICOLON);
        Some(b.build())
    }

    fn refresh_statistics_advice(&self, target: culprit_model::AdviceRelation<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::UPDATE_STATISTICS)
            .relation(target, &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(frag::SEMICOLON);
        Some(b.build())
    }

    fn end_session_advice(&self, session: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::UnquotedDigits, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::KILL).identifier(session, UnquotedDigits).fragment(frag::SEMICOLON);
        Some(b.build())
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        crate::advice_fragments::ADVICE_FRAGMENTS
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        Some(&crate::advice_fragments::ADVICE_SYNTAX)
    }

    fn is_generated_primary_key_name(&self, name: &str) -> bool {
        name.starts_with("PK__")
            && name.rsplit("__").next().is_some_and(|h| h.len() >= 8 && h.chars().all(|c| c.is_ascii_hexdigit()))
    }
}

/// SQL Server's `sysname` identifier length limit (128 UTF-16/Unicode characters).
pub const MAX_SYSNAME_CHARS: usize = 128;

fn is_forbidden_tsql_ddl_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Quote a T-SQL Unicode string literal (`N'...'`), doubling single quotes and rejecting
/// names over 128 characters (`sysname`), NUL, line breaks, BiDi/format overrides, and
/// control characters that could split a script batch (`GO`) or spoof DDL.
pub fn quote_unicode_string(value: &str) -> culprit_model::Result<String> {
    if value.chars().count() > MAX_SYSNAME_CHARS || value.chars().any(is_forbidden_tsql_ddl_char) {
        return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
    }
    let mut quoted = String::with_capacity(value.len() + 3);
    quoted.push_str("N'");
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    Ok(quoted)
}

/// Quote a T-SQL Extended Events session identifier unconditionally as `[...]` with `]` doubled,
/// rejecting empty names, names over 128 characters (`sysname`), NUL, line breaks, BiDi/format
/// overrides, and control characters.
pub fn quote_event_session_identifier(name: &str) -> culprit_model::Result<String> {
    if name.is_empty() || name.chars().count() > MAX_SYSNAME_CHARS || name.chars().any(is_forbidden_tsql_ddl_char) {
        return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
    }
    Mssql.quote(name).map_err(|_| culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")))
}

fn mutating_function(_: &str) -> bool {
    false
}

pub static GRAMMAR: GrammarProfile = GrammarProfile {
    editor_batch_word: Some("GO"),
    editor_configuration_section: None,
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
    statement_word_extra_continue: b"@#",
    predicate_case: PredicateCase::Preserve,
    bare_predicate_keywords: &[
        "and", "or", "not", "is", "null", "in", "like", "between", "case", "when", "then", "else", "end", "as",
        "collate", "exists", "distinct", "from",
    ],
    reserved_identifiers: &[],
    // T-SQL regular identifiers: a letter, `_`, `@` or `#`, then letters, digits, `@`, `#`, `$` or `_`.
    regular_identifier: culprit_model::dialect::RegularIdentifier {
        start: culprit_model::dialect::IdentifierChars { letters: true, digits: false, extra: b"_@#" },
        rest: culprit_model::dialect::IdentifierChars { letters: true, digits: true, extra: b"_@#$" },
    },
    dollar_quote: culprit_model::dialect::DollarQuote::Disabled,
    as_dollar_routine_bodies: false,
    unicode_quotes: None,
    parenthesized_parameter_prefixes: b"",
    e_prefixed_string_escapes: false,
    escape_string_continuation_space: b"",
    hash_line_comment: culprit_model::dialect::HashLineComment::Disabled,
    slash_line_comments: false,
    line_comment_end: culprit_model::dialect::LineCommentEnd::CrOrLf,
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
    counter_return: Some(culprit_model::dialect::CounterReturn::Projection {
        clause: "OUTPUT",
        updated_row: Some("INSERTED"),
        add_assignment: true,
    }),
    implicit_statement_boundary: Some(ImplicitStatementBoundary {
        second_statement: mssql_second_statement,
        error_hint: second_statement_hint,
    }),
    #[cfg(feature = "native-profile")]
    maintenance: Some(&MaintenanceGrammar {
        classify_non_create,
        create_index: Some(CreateIndexGrammar {
            modifiers: &["UNIQUE", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE", "SPATIAL"],
            or_replace: false,
            concurrently: false,
            if_not_exists: false,
            omitted_name: false,
            using_before_on: false,
            only_after_on: false,
        }),
    }),
    #[cfg(not(feature = "native-profile"))]
    maintenance: None,
    redact_template_leads: &["SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "VALUES"],
    redact_ddl_modifiers: &[
        "OR ALTER",
        "UNIQUE",
        "CLUSTERED",
        "NONCLUSTERED",
        "COLUMNSTORE",
        "SPATIAL",
        "XML",
        "PRIMARY",
        "DATABASE SCOPED",
        "EVENT",
        "SERVER",
    ],
    redact_definition_kinds: &[
        "PROCEDURE",
        "PROC",
        "FUNCTION",
        "TRIGGER",
        "DATABASE",
        "SCHEMA",
        "LOGIN",
        "USER",
        "ROLE",
        "CREDENTIAL",
        "ENDPOINT",
        "SESSION",
    ],
    own_syntax: Some(&crate::calls::TransactSql),
    redact_explain_forms: &[],
    redact_explain_paren_options: &[],
    redact_known_non_template_leads: &[
        &["CREATE", "EVENT"],
        &["ALTER", "DATABASE", "SCOPED", "CONFIGURATION"],
        &["ALTER", "SERVER"],
        &["CREATE"],
        &["ALTER"],
        &["DROP"],
        &["SET"],
        &["USE"],
        &["EXEC"],
        &["EXECUTE"],
        &["DECLARE"],
        &["GRANT"],
        &["REVOKE"],
        &["DENY"],
        &["BACKUP"],
        &["RESTORE"],
        &["BULK"],
        &["DBCC"],
        &["KILL"],
        &["SHUTDOWN"],
        &["RECONFIGURE"],
        &["CHECKPOINT"],
        &["BEGIN"],
        &["BEGIN", "TRAN"],
        &["BEGIN", "TRANSACTION"],
        &["BEGIN", "DISTRIBUTED", "TRAN"],
        &["BEGIN", "DISTRIBUTED", "TRANSACTION"],
        &["COMMIT"],
        &["COMMIT", "TRAN"],
        &["COMMIT", "TRANSACTION"],
        &["COMMIT", "WORK"],
        &["ROLLBACK"],
        &["ROLLBACK", "TRAN"],
        &["ROLLBACK", "TRANSACTION"],
        &["ROLLBACK", "WORK"],
        &["SAVE"],
        &["SAVE", "TRAN"],
        &["SAVE", "TRANSACTION"],
        &["IF"],
        &["ELSE"],
        &["WHILE"],
        &["RETURN"],
        &["GOTO"],
        &["PRINT"],
        &["RAISERROR"],
        &["THROW"],
        &["WAITFOR"],
        &["TRUNCATE"],
        &["OPEN"],
        &["CLOSE"],
        &["DEALLOCATE"],
        &["FETCH"],
        &["SETUSER"],
        &["REVERT"],
        &["ENABLE"],
        &["DISABLE"],
        &["RECEIVE"],
        &["SEND"],
        &["MOVE"],
        &["GET"],
        &["UPDATETEXT"],
        &["WRITETEXT"],
        &["READTEXT"],
        &["BREAK"],
        &["CONTINUE"],
        &["LINENO"],
        &["END"],
        &["ADD"],
    ],
    redact_batch_terminator: Some("GO"),
    redact_implicit_boundary_words: &[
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
        "ELSE",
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
    ],
    redact_implicit_boundary_exceptions: &[
        culprit_model::dialect::ImplicitBoundaryException::SetAfterUpdate,
        culprit_model::dialect::ImplicitBoundaryException::AlterTableActionBefore {
            word: "DROP",
            next: &["COLUMN", "CONSTRAINT", "INDEX", "PERIOD", "EDGE"],
        },
        culprit_model::dialect::ImplicitBoundaryException::AlterTableActionBefore { word: "ALTER", next: &["COLUMN"] },
        culprit_model::dialect::ImplicitBoundaryException::AlterTableActionBefore {
            word: "ENABLE",
            next: &["TRIGGER", "CHANGE_TRACKING"],
        },
        culprit_model::dialect::ImplicitBoundaryException::AlterTableActionBefore {
            word: "DISABLE",
            next: &["TRIGGER", "CHANGE_TRACKING"],
        },
        culprit_model::dialect::ImplicitBoundaryException::AlterTableActionUnlessNext {
            word: "ADD",
            forbidden_next: &["SIGNATURE", "COUNTER", "SENSITIVITY"],
        },
        culprit_model::dialect::ImplicitBoundaryException::DropIf,
        culprit_model::dialect::ImplicitBoundaryException::CaseClause("END"),
        culprit_model::dialect::ImplicitBoundaryException::CaseClause("ELSE"),
        culprit_model::dialect::ImplicitBoundaryException::AfterPreviousWord { word: "FETCH", prev: &["ROW", "ROWS"] },
        culprit_model::dialect::ImplicitBoundaryException::BeforeOpenParen("WITH"),
        culprit_model::dialect::ImplicitBoundaryException::BeforeNextWord {
            word: "WITH",
            next: &["TIES", "CHECK", "NOCHECK", "GRANT"],
        },
        culprit_model::dialect::ImplicitBoundaryException::BeforeNextWord { word: "MERGE", next: &["JOIN"] },
        culprit_model::dialect::ImplicitBoundaryException::SelectAfterSetOp,
        culprit_model::dialect::ImplicitBoundaryException::CteMainVerb("SELECT"),
        culprit_model::dialect::ImplicitBoundaryException::CteMainVerb("INSERT"),
        culprit_model::dialect::ImplicitBoundaryException::CteMainVerb("UPDATE"),
        culprit_model::dialect::ImplicitBoundaryException::CteMainVerb("DELETE"),
        culprit_model::dialect::ImplicitBoundaryException::CteMainVerb("MERGE"),
        culprit_model::dialect::ImplicitBoundaryException::InsertSourceSelect,
        culprit_model::dialect::ImplicitBoundaryException::CreateViewAsSelect,
        culprit_model::dialect::ImplicitBoundaryException::MergeThenAction("INSERT"),
        culprit_model::dialect::ImplicitBoundaryException::MergeThenAction("UPDATE"),
        culprit_model::dialect::ImplicitBoundaryException::MergeThenAction("DELETE"),
        culprit_model::dialect::ImplicitBoundaryException::AlterTableOnAction("DELETE"),
        culprit_model::dialect::ImplicitBoundaryException::AlterTableOnAction("UPDATE"),
    ],
    redact_cut_clauses: &[
        culprit_model::dialect::RedactCutClause::depth_zero_paren(&["OPTION"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["EXECUTE", "AS"]),
        culprit_model::dialect::RedactCutClause::depth_zero(&["AUTHORIZATION"]),
        culprit_model::dialect::RedactCutClause::any_depth(&["DATA_SOURCE"]),
        culprit_model::dialect::RedactCutClause::any_depth(&["CREDENTIAL"]),
        culprit_model::dialect::RedactCutClause::any_depth(&["FILE_FORMAT"]),
        culprit_model::dialect::RedactCutClause::any_depth(&["PASSWORD"]),
    ],
    redact_external_relation_functions: &["openquery", "openrowset", "opendatasource", "openxml"],
    redact_parameter_markers: &["?", "@name"],
    redact_pattern_operators: &["LIKE"],
    compilation_recheck_directive: Some(culprit_model::dialect::CompilationDirective {
        clause: "option",
        word: "recompile",
    }),
};

pub(super) static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
    mutating_function,
    read_starts: &["SELECT", "WITH"],
    side_effect_functions: &["openrowset", "opendatasource", "openquery"],
    side_effect_family: mssql_side_effect_family,
    deny_advisory_function_names: false,
    deny_explain_pragma: false,
    deny_next_value_for: true,
};

fn mssql_side_effect_family(n: &str) -> bool {
    n.starts_with("open") && matches!(n, "openrowset" | "opendatasource" | "openquery" | "openxml")
}

#[cfg(feature = "native-profile")]
fn classify_non_create(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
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
    if word(tokens, 0, "BACKUP") && (word(tokens, 1, "DATABASE") || word(tokens, 1, "LOG")) {
        return Ok(Some(MaintenanceKind::Backup));
    }
    let checks = ["CHECKDB", "CHECKTABLE", "CHECKFILEGROUP", "CHECKALLOC", "CHECKCATALOG", "CHECKCONSTRAINTS"];
    if word(tokens, 0, "DBCC") && checks.iter().any(|check| word(tokens, 1, check)) {
        return Ok(Some(MaintenanceKind::IntegrityCheck));
    }
    Ok(None)
}

/// The work that `sys.dm_exec_requests.command` names. It's there also when the text of the statement isn't.
#[cfg(feature = "native-profile")]
pub fn maintenance_command(command: &str) -> Option<MaintenanceKind> {
    match command {
        "BACKUP DATABASE" | "BACKUP LOG" => Some(MaintenanceKind::Backup),
        "CREATE INDEX" => Some(MaintenanceKind::IndexCreate),
        "UPDATE STATISTICS" => Some(MaintenanceKind::Statistics),
        _ if command.starts_with("DBCC") && command.contains("CHECK") => Some(MaintenanceKind::IntegrityCheck),
        _ => None,
    }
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

pub fn mssql_statement_keywords() -> &'static [&'static str] {
    MSSQL_STATEMENTS
}

fn second_statement_hint(word: &str) -> culprit_model::i18n::Message {
    culprit_model::message!("core.sql.mssql_second_statement_hint", word = word)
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

/// The grammar used to interpret filters and other SQL Server fragments.
pub fn filter_grammar() -> &'static GrammarProfile {
    &GRAMMAR
}

/// The table named by a statistics refresh, if all token readings agree.
/// `UPDATE statistics SET …` (including an alias) is an ordinary row update.
pub fn mssql_statistics_target_for_readings(readings: &[Vec<Token<'_>>]) -> Option<String> {
    let target = |tokens: &[Token<'_>]| -> Option<String> {
        if !matches!(tokens.first(), Some(Token::Word(w)) if w.eq_ignore_ascii_case("update"))
            || !matches!(tokens.get(1), Some(Token::Word(w)) if w.eq_ignore_ascii_case("statistics"))
            || tokens.iter().any(|t| matches!(t, Token::Word(w) if w.eq_ignore_ascii_case("set")))
        {
            return None;
        }
        let mut at = 2;
        loop {
            let name = match tokens.get(at)? {
                Token::Word(w) if !w.starts_with('@') => (*w).to_string(),
                Token::Quoted(w, b']') => w.replace("]]", "]"),
                Token::Quoted(w, b'"') => w.replace("\"\"", "\""),
                _ => return None,
            };
            if tokens.get(at + 1) != Some(&Token::Punct('.')) {
                return (!name.is_empty()).then_some(name);
            }
            at += 2;
        }
    };
    let first = target(readings.first()?)?;
    readings.iter().all(|tokens| target(tokens).as_deref() == Some(first.as_str())).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "native-profile")]
    #[test]
    fn the_command_of_a_request_names_maintenance_and_no_other_work() {
        use culprit_model::MaintenanceKind::*;
        for (command, kind) in [
            ("BACKUP DATABASE", Some(Backup)),
            ("BACKUP LOG", Some(Backup)),
            ("DBCC TABLE CHECK", Some(IntegrityCheck)),
            ("CREATE INDEX", Some(IndexCreate)),
            ("UPDATE STATISTICS", Some(Statistics)),
            ("DBCC", None),
            ("RESTORE DATABASE", None),
            ("UPDATE", None),
            ("SELECT", None),
        ] {
            assert_eq!(super::maintenance_command(command), kind, "{command}");
        }
    }

    #[cfg(feature = "native-profile")]
    #[test]
    fn a_backup_and_a_check_are_named_by_both_of_their_words() {
        use culprit_model::MaintenanceKind::*;
        for (sql, kind) in [
            ("BACKUP DATABASE shop TO DISK = 'shop.bak'", Some(Backup)),
            ("BACKUP LOG shop TO DISK = 'shop.trn'", Some(Backup)),
            ("BACKUP CERTIFICATE shop_cert TO FILE = 'shop.cer'", None),
            ("DROP DATABASE shop", None),
            ("DBCC CHECKDB (shop)", Some(IntegrityCheck)),
            ("DBCC CHECKCONSTRAINTS (orders)", Some(IntegrityCheck)),
            ("DBCC FREEPROCCACHE", None),
        ] {
            let named = culprit_model::sql::maintenance_statement_for_grammar(sql, &GRAMMAR).unwrap();
            assert_eq!(named, kind, "{sql}");
        }
    }

    #[test]
    fn a_definition_shows_its_name_and_hides_its_body() {
        for (sql, shown) in [
            ("ALTER PROCEDURE dbo.PlaceOrder AS SELECT 'secret'", "ALTER PROCEDURE dbo.PlaceOrder …"),
            ("CREATE PROC PlaceOrder @who nvarchar(9) = 'secret' AS RETURN 7", "CREATE PROC PlaceOrder …"),
            (
                "CREATE OR ALTER PROCEDURE [dbo].[Place Order] @who int = 7 AS SELECT 'secret'",
                "CREATE OR ALTER PROCEDURE [dbo].[Place Order] …",
            ),
            (
                r#"ALTER FUNCTION "dbo"."Total" (@id int = 7) RETURNS int AS BEGIN RETURN 7 END"#,
                r#"ALTER FUNCTION "dbo"."Total" …"#,
            ),
            (
                "CREATE TRIGGER dbo.audit ON dbo.orders AFTER INSERT AS SELECT 'secret'",
                "CREATE TRIGGER dbo.audit ON dbo.orders …",
            ),
            (
                "CREATE OR ALTER VIEW dbo.open_orders AS SELECT id FROM dbo.orders WHERE state = 'secret'",
                "CREATE OR ALTER VIEW dbo.open_orders AS SELECT id FROM dbo.orders WHERE state = '?'",
            ),
            (
                "ALTER VIEW open_orders AS SELECT id FROM dbo.orders WHERE id = 7",
                "ALTER VIEW open_orders AS SELECT id FROM dbo.orders WHERE id = ?",
            ),
            // A text can be cut in the middle of a value or of a name.
            ("CREATE PROCEDURE dbo.PlaceOrder @who varchar(9) = 'secr", "CREATE PROCEDURE dbo.PlaceOrder …"),
            ("ALTER PROCEDURE dbo.[Place Or", "ALTER PROCEDURE …"),
            (
                "ALTER PROCEDURE /* secret */ dbo.PlaceOrder /* secret */ @id int = 7 AS SELECT 7",
                "ALTER PROCEDURE /* … */ dbo.PlaceOrder …",
            ),
            ("DROP PROCEDURE IF EXISTS dbo.a, [b c]", "DROP PROCEDURE IF EXISTS dbo.a, [b c]"),
            (
                "DROP TRIGGER audit ON DATABASE\nDROP FUNCTION dbo.f",
                "DROP TRIGGER audit ON DATABASE\nDROP FUNCTION dbo.f",
            ),
            ("DROP VIEW dbo.open_orders", "DROP VIEW dbo.open_orders"),
            ("CREATE DATABASE [Shop]", "CREATE DATABASE [Shop]"),
            ("ALTER DATABASE shop SET RECOVERY SIMPLE", "ALTER DATABASE shop …"),
            ("ALTER DATABASE SCOPED CONFIGURATION SET MAXDOP = 7", "ALTER DATABASE SCOPED CONFIGURATION …"),
            ("CREATE LOGIN ada WITH PASSWORD = 'secret'", "CREATE LOGIN ada …"),
            ("CREATE USER [ada@corp] FOR LOGIN ada", "CREATE USER [ada@corp] …"),
            ("ALTER ROLE db_owner ADD MEMBER ada", "ALTER ROLE db_owner …"),
            ("CREATE SERVER ROLE auditors", "CREATE SERVER ROLE auditors"),
            ("CREATE SCHEMA sales AUTHORIZATION ada", "CREATE SCHEMA sales …"),
            (
                "CREATE DATABASE SCOPED CREDENTIAL store WITH IDENTITY = 'ada', SECRET = 'secret'",
                "CREATE DATABASE SCOPED CREDENTIAL store …",
            ),
            ("ALTER CREDENTIAL store WITH IDENTITY = 'ada', SECRET = 'secret'", "ALTER CREDENTIAL store …"),
            ("CREATE ENDPOINT mirror STATE = STARTED AS TCP (LISTENER_PORT = 7022)", "CREATE ENDPOINT mirror …"),
            ("ALTER EVENT SESSION waits ON SERVER STATE = START", "ALTER EVENT SESSION waits …"),
            ("DROP LOGIN ada", "DROP LOGIN ada"),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, &GRAMMAR), shown);
        }
    }

    #[test]
    fn a_statement_about_a_transaction_keeps_its_keywords_and_hides_every_value() {
        for (sql, shown) in [
            ("COMMIT", "COMMIT"),
            ("COMMIT TRANSACTION", "COMMIT TRANSACTION"),
            ("commit tran;", "COMMIT TRAN;"),
            ("ROLLBACK WORK", "ROLLBACK WORK"),
            ("BEGIN DISTRIBUTED TRAN", "BEGIN DISTRIBUTED TRAN"),
            ("COMMIT TRANSACTION order_4711", "COMMIT TRANSACTION …"),
            ("ROLLBACK TRAN @order_4711", "ROLLBACK TRAN …"),
            ("SAVE TRAN order_4711", "SAVE TRAN …"),
            ("BEGIN TRAN order_4711 WITH MARK 'secret'", "BEGIN TRAN …"),
            ("COMMIT /* secret */ TRANSACTION", "COMMIT TRANSACTION …"),
            ("COMMIT TRAN WITH (DELAYED_DURABILITY = ON)", "COMMIT TRAN …"),
            ("BEGIN TRY", "BEGIN …"),
            (
                "BEGIN TRANSACTION; UPDATE t SET n = 4711; COMMIT TRAN",
                "BEGIN TRANSACTION; UPDATE t SET n = ?; COMMIT TRAN",
            ),
            (
                "SET CONTEXT_INFO 0x4711; BEGIN TRAN; SET LOCK_TIMEOUT 4711; COMMIT TRAN",
                "SET …; BEGIN TRAN; SET …; COMMIT TRAN",
            ),
        ] {
            let redacted = culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
            assert_eq!(redacted, shown);
            assert_eq!(culprit_model::sql::redact_sql_for_grammar(&redacted, &GRAMMAR), shown);
        }
    }

    /// Temporary tables are often called `#open` or `#update`.
    #[test]
    fn a_word_after_a_hash_or_an_at_sign_is_a_name_and_never_a_keyword() {
        let shown = |sql: &str| culprit_model::sql::redact_sql_for_grammar(sql, &GRAMMAR);
        for word in ["open", "close", "update", "delete", "exec", "work"] {
            for name in [format!("#{word}"), format!("##{word}")] {
                for (before, after) in [
                    (
                        "INSERT INTO NAME SELECT c FROM t WHERE n = 'Ada'",
                        "INSERT INTO NAME SELECT c FROM t WHERE n = '?'",
                    ),
                    ("DROP TABLE IF EXISTS NAME; SELECT 4711", "DROP TABLE IF EXISTS NAME; SELECT ?"),
                    ("SELECT n\nFROM\n    NAME o\nWHERE n = 'Ada'", "SELECT n\nFROM\n    NAME o\nWHERE n = '?'"),
                    ("EXEC NAME 4711", "EXEC NAME ?"),
                ] {
                    let expected = after.replace("NAME", &name);
                    assert_eq!(shown(&before.replace("NAME", &name)), expected);
                    assert_eq!(shown(&expected), expected);
                }
                assert!(GRAMMAR.is_regular_identifier(&name));
            }
            let variable = format!("SELECT @{word} = n FROM t WHERE n = ");
            assert_eq!(shown(&format!("{variable}'Ada'")), format!("{variable}'?'"));
        }
        assert_eq!(shown("SELECT n\n# Ada\nFROM t"), "SELECT n\n# …\nFROM t", "a hash alone begins no name");
        assert!(!shown("SELECT n FROM t WHERE n = #4711").contains("4711"), "a number is a value");
    }

    /// A read of `#update` was refused as a second statement.
    #[test]
    fn a_temporary_table_named_like_a_statement_starts_none() {
        let single = |sql: &str| culprit_model::sql::single_statement_for_grammar(sql, &GRAMMAR).is_ok();
        for word in MSSQL_STATEMENTS {
            for name in [format!("#{word}"), format!("##{}", word.to_lowercase())] {
                assert!(single(&format!("SELECT o.id FROM {name} o WHERE o.id = 1")), "{name}");
                assert!(!single(&format!("SELECT o.id FROM {name} o EXEC refresh_stock")), "{name}");
            }
        }
        assert!(!single("SELECT o.id FROM # OPEN stock"), "a hash alone begins no name");
    }

    #[test]
    fn a_primary_key_without_a_name_is_known_by_the_one_the_server_made_up() {
        for (name, generated) in [
            ("PK__events__3213E83FAE835E88", true),
            ("PK__events__3213E83F", true),
            ("PK__events__3213E83", false),
            ("PK__events__archived2025", false),
            ("ix__events__3213E83F", false),
            ("PK_events", false),
        ] {
            assert_eq!(Mssql.is_generated_primary_key_name(name), generated, "{name}");
        }
    }

    #[test]
    fn only_a_lowercase_self_copy_has_the_internal_index_build_shape() {
        let owner = Mssql.plan_expressions().unwrap();
        assert!(owner.is_internal_index_build("insert [dbo].[orders] select * from [dbo].[orders]"));
        for statement in [
            "insert [orders] select * from [archive]",
            "insert [Orders] select * from [Orders]",
            "INSERT [orders] SELECT * FROM [orders]",
            "insert orders select * from orders",
            "insert [orders] select * from [orders] where 1 = 1",
        ] {
            assert!(!owner.is_internal_index_build(statement), "{statement}");
        }
    }

    #[test]
    fn index_ddl_keeps_quoting_columns_filter_and_online_mode() {
        use culprit_model::{AdviceDisclosure, AdviceIndexKeys, AdviceRelation, AdviceSql, NewIndexSpec};
        let granted =
            |sql: Option<AdviceSql>| sql.unwrap().render(AdviceDisclosure::Granted, &Mssql, &GRAMMAR).unwrap();
        let index = NewIndexSpec {
            target: AdviceRelation::Qualified { schema: "sales", table: "stock" },
            unique: true,
            name: "ix]stock",
            keys: AdviceIndexKeys::Catalog(&["tenant_id".into(), "sku DESC".into()]),
            include: &["TENANT_ID".into(), "payload".into()],
            filter: Some("[active] = 1"),
            online: Online::Yes,
            parts: &[],
        };
        assert_eq!(
            granted(Mssql.create_index_advice(&index)),
            "CREATE UNIQUE NONCLUSTERED INDEX [ix]]stock]\n    ON [sales].[stock] ([tenant_id], [sku] DESC)\n    INCLUDE ([payload])\n    WHERE [active] = 1\n    WITH (ONLINE = ON);",
        );
        assert_eq!(
            granted(Mssql.drop_index_advice("sales", "stock", "ix]stock")),
            "DROP INDEX [ix]]stock] ON [sales].[stock];",
        );
        assert_eq!(granted(Mssql.refresh_statistics_advice(index.target)), "UPDATE STATISTICS [sales].[stock];");
    }

    #[test]
    fn read_admission_keeps_implicit_boundaries_and_side_effect_families() {
        assert!(std::ptr::eq(filter_grammar(), &GRAMMAR));
        let boundary = GRAMMAR.implicit_statement_boundary.as_ref().unwrap();
        let second_statement = boundary.second_statement;
        let select = [Token::Word("SELECT"), Token::Word("sku"), Token::Word("FROM"), Token::Word("stock")];
        assert_eq!(second_statement(&select), None);
        let mut batch = select.to_vec();
        batch.extend([Token::Word("EXEC"), Token::Word("refresh_stock")]);
        assert_eq!(second_statement(&batch), Some("EXEC"));
        assert!(mssql_statement_keywords().contains(&"EXEC"));
        assert!((READ_SAFETY.side_effect_family)("openxml"));
        assert!(READ_SAFETY.deny_next_value_for);
    }

    #[test]
    fn statistics_target_requires_one_agreed_identifier_across_readings() {
        let reading = |leaf| {
            vec![Token::Word("UPDATE"), Token::Word("STATISTICS"), Token::Word("sales"), Token::Punct('.'), leaf]
        };
        let bracketed = reading(Token::Quoted("stock]]daily", b']'));
        let double_quoted = reading(Token::Quoted("stock]daily", b'"'));
        let different = reading(Token::Word("items"));
        assert_eq!(
            mssql_statistics_target_for_readings(&[bracketed.clone(), double_quoted]).as_deref(),
            Some("stock]daily"),
        );
        assert_eq!(mssql_statistics_target_for_readings(&[bracketed, different]), None);
        assert_eq!(
            mssql_statistics_target_for_readings(&[vec![
                Token::Word("UPDATE"),
                Token::Word("statistics"),
                Token::Word("SET"),
            ]]),
            None,
        );
        assert_eq!(mssql_statistics_target_for_readings(&[]), None);
    }

    #[test]
    fn quote_unicode_string_doubles_quotes_and_rejects_control_and_line_breaks() {
        assert_eq!(quote_unicode_string("shop").unwrap(), "N'shop'");
        assert_eq!(quote_unicode_string("o'brien").unwrap(), "N'o''brien'");
        assert_eq!(quote_unicode_string("café").unwrap(), "N'café'");
        for bad in ["a\0b", "a\nb", "a\r\nb", "a\u{2028}b", "a\u{2029}b", "a\x1ab"] {
            let err = quote_unicode_string(bad).expect_err(&format!("must reject {bad:?}"));
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "{bad:?}");
        }
    }

    #[test]
    fn quote_event_session_identifier_quotes_special_names_and_rejects_control_chars() {
        assert_eq!(quote_event_session_identifier("culprit_errors").unwrap(), "[culprit_errors]");
        assert_eq!(quote_event_session_identifier("my]session").unwrap(), "[my]]session]");
        assert_eq!(quote_event_session_identifier("select").unwrap(), "[select]");
        assert_eq!(quote_event_session_identifier("a'b").unwrap(), "[a'b]");
        for bad in ["", "a\0b", "a\nDROP DATABASE master", "a\r\nGO"] {
            let err = quote_event_session_identifier(bad).expect_err(&format!("must reject {bad:?}"));
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "{bad:?}");
        }
    }

    #[test]
    fn quote_event_session_and_unicode_string_always_bracket_enforce_sysname_and_refuse_bidi_format_chars() {
        for word in [
            "culprit_errors",
            "culprit_lock_escalation",
            "on",
            "table",
            "from",
            "where",
            "order",
            "group",
            "database",
            "user",
            "index",
            "default",
        ] {
            assert_eq!(quote_event_session_identifier(word).unwrap(), format!("[{word}]"));
        }

        let max_len = "a".repeat(128);
        assert_eq!(quote_event_session_identifier(&max_len).unwrap(), format!("[{max_len}]"));
        assert_eq!(quote_unicode_string(&max_len).unwrap(), format!("N'{max_len}'"));

        let too_long = "a".repeat(129);
        assert_eq!(quote_event_session_identifier(&too_long).unwrap_err().code, culprit_model::ErrorCode::InvalidInput);
        assert_eq!(quote_unicode_string(&too_long).unwrap_err().code, culprit_model::ErrorCode::InvalidInput);

        let bidi_and_format = [
            '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{FEFF}',
        ];
        for ch in bidi_and_format {
            let value = format!("db{ch}name");
            assert_eq!(
                quote_event_session_identifier(&value).unwrap_err().code,
                culprit_model::ErrorCode::InvalidInput,
                "identifier must reject U+{:04X}",
                ch as u32
            );
            assert_eq!(
                quote_unicode_string(&value).unwrap_err().code,
                culprit_model::ErrorCode::InvalidInput,
                "unicode string must reject U+{:04X}",
                ch as u32
            );
        }
    }
}
