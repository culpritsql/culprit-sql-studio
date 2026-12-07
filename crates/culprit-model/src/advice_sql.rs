//! Typed product-generated SQL advice rendered directly from typed parts under an explicit disclosure policy.
//!
//! Product-authored advice SQL never passes through the statement redactor. Every dynamic piece is carried
//! with its semantic kind so rendering at the granted level uses the engine's quoter and rendering at the
//! redacted level preserves product text and schema-object identifiers while masking sensitive identifiers,
//! user-derived expressions, and user-derived values.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::Result;
use crate::dialect::{Dialect, GrammarProfile, SettingTextLiteral};
use crate::disclosure::SqlDisclosure;
use crate::redaction_token::SensitiveKind;

/// Maximum UTF-8 byte length accepted for an identifier rendered into product advice SQL.
pub const MAX_ADVICE_IDENTIFIER_BYTES: usize = 1024;
/// Maximum UTF-8 byte length accepted for a user-derived literal value rendered into product advice SQL.
pub const MAX_ADVICE_VALUE_BYTES: usize = 4096;
/// Maximum UTF-8 byte length accepted for a user-derived SQL expression rendered into product advice SQL.
pub const MAX_ADVICE_EXPRESSION_BYTES: usize = 65_536;
/// Maximum decimal digit length accepted for an unquoted unsigned integer identifier or value.
const MAX_UNSIGNED_DIGITS: usize = 20;

/// Static product-authored SQL text (keywords, punctuation, chosen static constants, guidance comments).
///
/// Constructible in Rust only from `&'static str`. Has no `Display`, `Deref`, `From<String>`, or `From<&str>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(transparent)]
#[ts(type = "string")]
#[engine_owners(api = crate)]
pub struct AdviceProductText(#[engine_owners(ignore = "static product SQL text")] Cow<'static, str>);

impl AdviceProductText {
    pub const fn new(text: &'static str) -> Self {
        Self(Cow::Borrowed(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Closed unit vocabulary for product-computed sizes (`4GB`, `64MB`, `256kB`, `4G`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum AdviceSizeUnit {
    #[serde(rename = "B")]
    Bytes,
    #[serde(rename = "kB")]
    Kilobytes,
    #[serde(rename = "KB")]
    KilobytesUpper,
    #[serde(rename = "MB")]
    Megabytes,
    #[serde(rename = "GB")]
    Gigabytes,
    #[serde(rename = "TB")]
    Terabytes,
    #[serde(rename = "K")]
    ShortK,
    #[serde(rename = "M")]
    ShortM,
    #[serde(rename = "G")]
    ShortG,
    #[serde(rename = "T")]
    ShortT,
}

impl AdviceSizeUnit {
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Bytes => "B",
            Self::Kilobytes => "kB",
            Self::KilobytesUpper => "KB",
            Self::Megabytes => "MB",
            Self::Gigabytes => "GB",
            Self::Terabytes => "TB",
            Self::ShortK => "K",
            Self::ShortM => "M",
            Self::ShortG => "G",
            Self::ShortT => "T",
        }
    }
}

/// How an identifier part is rendered by the engine's quoter at the granted level (and for schema objects at both).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum AdviceIdentifierQuote {
    /// Engine dialect identifier quoting (`Dialect::quote`).
    #[default]
    Engine,
    /// Always-delimited grammar identifier quoting (`GrammarProfile::quote_strict`).
    Strict,
    /// Engine event-session identifier quoting (`Dialect::quote_event_session`).
    EventSession,
    /// Validated ASCII decimal integer (e.g. a numeric session PID).
    UnquotedDigits,
    /// Engine single-quoted string literal carrying a sensitive identifier (e.g. a query or node id).
    StringLiteral,
    /// Unicode-prefixed string literal (`N'...'`) carrying a sensitive identifier (e.g. an event-session database filter).
    UnicodeStringLiteral,
}

/// How a user-derived literal value is quoted at the granted disclosure level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum AdviceLiteralStyle {
    /// Engine setting literal (`GrammarProfile::setting_literal`).
    #[default]
    Setting,
    /// Single-quoted string literal escaped according to the grammar.
    String,
    /// Unicode-prefixed string literal (`N'...'`).
    UnicodeString,
    /// Validated ASCII unsigned decimal integer.
    UnsignedInt,
}

/// One typed segment of product-generated SQL advice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum AdvicePart {
    /// Static product-authored SQL text (keywords, syntax, guidance comments, static constants).
    Product { text: AdviceProductText },
    /// Product-computed integer recommendation (rendered identically at granted and redacted levels).
    ProductNumber { value: i64 },
    /// Product-computed size recommendation with a closed unit (rendered identically at both levels).
    ProductSize { value: u64, unit: AdviceSizeUnit },
    /// Schema-object identifier (schema, table, index, column, constraint, statistics, sequence).
    /// Validated and rendered through the engine's quoter at both disclosure levels.
    SchemaObject {
        name: String,
        #[serde(default)]
        quote: AdviceIdentifierQuote,
    },
    /// Sensitive identifier (database, server, login, session id, file path, node, etc.).
    /// Rendered through the engine's quoter at granted level, and via [`SensitiveKind::sql_placeholder`] when redacted.
    SensitiveIdentifier {
        sensitive: SensitiveKind,
        value: String,
        #[serde(default)]
        quote: AdviceIdentifierQuote,
    },
    /// User- or catalog-derived SQL expression (e.g. partial index filter, column default).
    /// Rendered verbatim at granted level and via the S9 expression redactor at redacted level.
    UserExpression { text: String },
    /// User- or snapshot-derived literal value.
    /// Quoted by the engine at granted level and rendered as `?` at redacted level.
    UserValue {
        value: String,
        #[serde(default)]
        style: AdviceLiteralStyle,
    },
}

impl AdvicePart {
    pub const fn product(text: &'static str) -> Self {
        Self::Product { text: AdviceProductText::new(text) }
    }

    pub const fn product_number(value: i64) -> Self {
        Self::ProductNumber { value }
    }

    pub const fn product_size(value: u64, unit: AdviceSizeUnit) -> Self {
        Self::ProductSize { value, unit }
    }

    pub fn schema_object(name: impl Into<String>, quote: AdviceIdentifierQuote) -> Self {
        Self::SchemaObject { name: name.into(), quote }
    }

    pub fn sensitive(sensitive: SensitiveKind, value: impl Into<String>, quote: AdviceIdentifierQuote) -> Self {
        Self::SensitiveIdentifier { sensitive, value: value.into(), quote }
    }

    pub fn user_expression(text: impl Into<String>) -> Self {
        Self::UserExpression { text: text.into() }
    }

    pub fn user_value(value: impl Into<String>, style: AdviceLiteralStyle) -> Self {
        Self::UserValue { value: value.into(), style }
    }
}

/// Ordered typed parts forming product-authored advice SQL.
///
/// Never constructible from a dynamic `String` or `&str`, never implements `Display` or `Deref`,
/// and serializes as a typed JSON object (`{"parts": [...]}`) rather than rendered SQL text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct AdviceSql {
    parts: Vec<AdvicePart>,
}

impl AdviceSql {
    pub fn builder() -> AdviceSqlBuilder {
        AdviceSqlBuilder { parts: Vec::new() }
    }

    pub fn static_sql(text: &'static str) -> Self {
        let mut builder = Self::builder();
        builder.text(text);
        builder.build()
    }

    pub fn from_parts(parts: Vec<AdvicePart>) -> Self {
        Self { parts }
    }

    /// Join non-empty advice blocks with a static separator (such as `"\n"`).
    pub fn join(items: impl IntoIterator<Item = Self>, separator: &'static str) -> Option<Self> {
        let mut parts = Vec::new();
        let mut first = true;
        for item in items {
            if item.parts.is_empty() {
                continue;
            }
            if !first && !separator.is_empty() {
                parts.push(AdvicePart::product(separator));
            }
            parts.extend(item.parts);
            first = false;
        }
        (!parts.is_empty()).then_some(Self { parts })
    }

    pub fn concat(mut self, other: Self) -> Self {
        self.parts.extend(other.parts);
        self
    }

    pub fn parts(&self) -> &[AdvicePart] {
        &self.parts
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// Render the advice SQL under `policy` using the engine's quoter and grammar.
    ///
    /// Any identifier or literal refused by the quoter (empty, NUL, control, BiDi, or oversized)
    /// turns the entire advice into a typed refusal, never partial SQL.
    pub fn render(&self, policy: SqlDisclosure, dialect: &dyn Dialect, grammar: &GrammarProfile) -> Result<String> {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                AdvicePart::Product { text } => out.push_str(text.as_str()),
                AdvicePart::ProductNumber { value } => {
                    use std::fmt::Write;
                    let _ = write!(out, "{value}");
                }
                AdvicePart::ProductSize { value, unit } => {
                    use std::fmt::Write;
                    let _ = write!(out, "{value}{}", unit.suffix());
                }
                AdvicePart::SchemaObject { name, quote } => {
                    out.push_str(&render_identifier(name, *quote, dialect, grammar)?);
                }
                AdvicePart::SensitiveIdentifier { sensitive, value, quote } => {
                    // Always validate the identifier shape so a malformed name is refused at every level.
                    let rendered = render_identifier(value, *quote, dialect, grammar)?;
                    if policy.allows_original() {
                        out.push_str(&rendered);
                    } else {
                        out.push_str(sensitive.sql_placeholder());
                    }
                }
                AdvicePart::UserExpression { text } => {
                    if text.len() > MAX_ADVICE_EXPRESSION_BYTES || text.contains('\0') {
                        return Err(crate::invalid_source());
                    }
                    if policy.allows_original() {
                        out.push_str(text);
                    } else {
                        out.push_str(&crate::sql::redact_expression_for_grammar(text, grammar));
                    }
                }
                AdvicePart::UserValue { value, style } => {
                    if value.len() > MAX_ADVICE_VALUE_BYTES {
                        return Err(crate::invalid_source());
                    }
                    if policy.allows_original() {
                        out.push_str(&render_literal(value, *style, grammar)?);
                    } else {
                        out.push('?');
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Incremental builder for [`AdviceSql`]. Every method accepts only typed parts.
#[derive(Clone, Debug, Default)]
pub struct AdviceSqlBuilder {
    parts: Vec<AdvicePart>,
}

impl AdviceSqlBuilder {
    pub fn text(&mut self, text: &'static str) -> &mut Self {
        if !text.is_empty() {
            self.parts.push(AdvicePart::product(text));
        }
        self
    }

    pub fn number(&mut self, value: i64) -> &mut Self {
        self.parts.push(AdvicePart::product_number(value));
        self
    }

    pub fn size(&mut self, value: u64, unit: AdviceSizeUnit) -> &mut Self {
        self.parts.push(AdvicePart::product_size(value, unit));
        self
    }

    pub fn schema_object(&mut self, name: impl Into<String>, quote: AdviceIdentifierQuote) -> &mut Self {
        self.parts.push(AdvicePart::schema_object(name, quote));
        self
    }

    /// Push a dot-qualified schema-object reference (e.g. `schema.table`), skipping empty leading parts.
    pub fn qualified_object(&mut self, components: &[&str], quote: AdviceIdentifierQuote) -> &mut Self {
        let mut count = 0usize;
        for &component in components {
            if component.is_empty() {
                continue;
            }
            if count > 0 {
                self.parts.push(AdvicePart::product("."));
            }
            self.parts.push(AdvicePart::schema_object(component, quote));
            count += 1;
        }
        if count == 0 {
            self.parts.push(AdvicePart::schema_object(String::new(), quote));
        }
        self
    }

    pub fn sensitive(
        &mut self,
        sensitive: SensitiveKind,
        value: impl Into<String>,
        quote: AdviceIdentifierQuote,
    ) -> &mut Self {
        self.parts.push(AdvicePart::sensitive(sensitive, value, quote));
        self
    }

    pub fn expression(&mut self, text: impl Into<String>) -> &mut Self {
        self.parts.push(AdvicePart::user_expression(text));
        self
    }

    pub fn value(&mut self, value: impl Into<String>, style: AdviceLiteralStyle) -> &mut Self {
        self.parts.push(AdvicePart::user_value(value, style));
        self
    }

    pub fn push_advice(&mut self, advice: AdviceSql) -> &mut Self {
        self.parts.extend(advice.parts);
        self
    }

    pub fn build(self) -> AdviceSql {
        AdviceSql { parts: self.parts }
    }
}

/// Provenance of non-product SQL carried alongside product advice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum StatementSqlSource {
    /// Edited or echoed SQL originally supplied by the user (e.g. `sql_lint` in-place DDL rewrites).
    User,
    /// SQL returned by the database engine itself (e.g. captured `CREATE TABLE` DDL or native tuning scripts).
    Engine,
}

/// SQL attached to a finding, table DDL item, tile, or drift item.
///
/// Product-generated advice uses [`SuggestedSql::Advice`], rendered directly from typed parts without
/// passing through the statement redactor. User- or engine-supplied SQL uses [`SuggestedSql::Statement`],
/// which passes through the statement redactor at the redacted disclosure level.
///
/// Serializes as a tagged JSON object, never a bare string, refusing legacy string-form saved advice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum SuggestedSql {
    Advice(AdviceSql),
    Statement { text: String, source: StatementSqlSource },
}

impl SuggestedSql {
    pub fn advice(sql: AdviceSql) -> Self {
        Self::Advice(sql)
    }

    pub fn static_advice(text: &'static str) -> Self {
        Self::Advice(AdviceSql::static_sql(text))
    }

    pub fn user_statement(text: impl Into<String>) -> Self {
        Self::Statement { text: text.into(), source: StatementSqlSource::User }
    }

    pub fn engine_statement(text: impl Into<String>) -> Self {
        Self::Statement { text: text.into(), source: StatementSqlSource::Engine }
    }

    pub fn as_advice(&self) -> Option<&AdviceSql> {
        match self {
            Self::Advice(sql) => Some(sql),
            Self::Statement { .. } => None,
        }
    }

    pub fn render(&self, policy: SqlDisclosure, dialect: &dyn Dialect, grammar: &GrammarProfile) -> Result<String> {
        match self {
            Self::Advice(sql) => sql.render(policy, dialect, grammar),
            Self::Statement { text, .. } => Ok(policy.sql(text).into_owned()),
        }
    }
}

fn is_forbidden_sql_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{2028}'
                | '\u{2029}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn validate_advice_identifier(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_ADVICE_IDENTIFIER_BYTES || name.chars().any(is_forbidden_sql_char) {
        return Err(crate::invalid_source());
    }
    Ok(())
}

fn validate_unsigned_digits(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_UNSIGNED_DIGITS || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(crate::invalid_source());
    }
    Ok(())
}

fn render_identifier(
    name: &str,
    quote: AdviceIdentifierQuote,
    dialect: &dyn Dialect,
    grammar: &GrammarProfile,
) -> Result<String> {
    match quote {
        AdviceIdentifierQuote::Engine => {
            validate_advice_identifier(name)?;
            Ok(dialect.quote(name))
        }
        AdviceIdentifierQuote::Strict => {
            validate_advice_identifier(name)?;
            Ok(grammar.quote_strict(name))
        }
        AdviceIdentifierQuote::EventSession => {
            validate_advice_identifier(name)?;
            dialect.quote_event_session(name)
        }
        AdviceIdentifierQuote::UnquotedDigits => {
            validate_unsigned_digits(name)?;
            Ok(name.to_owned())
        }
        AdviceIdentifierQuote::StringLiteral => {
            validate_advice_identifier(name)?;
            quote_string_literal(name, grammar)
        }
        AdviceIdentifierQuote::UnicodeStringLiteral => {
            validate_advice_identifier(name)?;
            quote_unicode_string_literal(name)
        }
    }
}

fn quote_string_literal(value: &str, grammar: &GrammarProfile) -> Result<String> {
    if value.chars().any(is_forbidden_sql_char) {
        return Err(crate::invalid_source());
    }
    let doubled = value.replace('\'', "''");
    Ok(match grammar.setting_text_literal {
        SettingTextLiteral::EscapePrefixRejectNul if value.contains('\\') => {
            format!("E'{}'", doubled.replace('\\', "\\\\"))
        }
        SettingTextLiteral::EscapedBackslash => format!("'{}'", doubled.replace('\\', "\\\\")),
        SettingTextLiteral::HexOnUnsafeBytes => format!("'{}'", doubled.replace('\\', "\\\\")),
        _ => format!("'{doubled}'"),
    })
}

fn quote_unicode_string_literal(value: &str) -> Result<String> {
    if value.chars().any(is_forbidden_sql_char) {
        return Err(crate::invalid_source());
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

fn render_literal(value: &str, style: AdviceLiteralStyle, grammar: &GrammarProfile) -> Result<String> {
    match style {
        AdviceLiteralStyle::Setting => {
            if value.chars().any(|ch| ch.is_control() && !matches!(ch, '\0' | '\x1a') || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')) {
                return Err(crate::invalid_source());
            }
            grammar.setting_literal(value).ok_or_else(crate::invalid_source)
        }
        AdviceLiteralStyle::String => quote_string_literal(value, grammar),
        AdviceLiteralStyle::UnicodeString => quote_unicode_string_literal(value),
        AdviceLiteralStyle::UnsignedInt => {
            validate_unsigned_digits(value)?;
            Ok(value.to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::{
        Backslash, DashCommentRule, DollarQuote, DoubleQuote, HashLineComment, IdentifierQuote, LineCommentEnd,
        PredicateCase, PreviewLimit, SqlMode,
    };
    use crate::disclosure::QueryAccess;

    struct GrantAll;
    impl QueryAccess for GrantAll {
        fn allows_original_sql(&self, _: &crate::EngineId) -> bool {
            true
        }
    }

    struct QuoteDoubleDialect;
    impl Dialect for QuoteDoubleDialect {
        fn quote(&self, ident: &str) -> String {
            format!("\"{}\"", ident.replace('"', "\"\""))
        }
        fn drop_index(&self, _: &str, _: &str, _: &str) -> String {
            String::new()
        }
        fn refresh_statistics(&self, _: &str) -> Option<String> {
            None
        }
        fn end_session(&self, _: &str) -> Option<String> {
            None
        }
    }

    static TEST_GRAMMAR: GrammarProfile = GrammarProfile {
        editor_batch_word: None,
        editor_configuration_section: None,
        strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
        modes: &[SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier }],
        default_double_quote: DoubleQuote::Identifier,
        default_string_backslash_escapes: false,
        ansi_quotes_sql_mode: false,
        accept_bracket_identifiers: false,
        accept_backtick_identifiers: false,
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
        dollar_quote: DollarQuote::Disabled,
        as_dollar_routine_bodies: false,
        unicode_quotes: None,
        parenthesized_parameter_prefixes: b"",
        e_prefixed_string_escapes: false,
        escape_string_continuation_space: b"",
        hash_line_comment: HashLineComment::Disabled,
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
        setting_text_literal: SettingTextLiteral::EscapePrefixRejectNul,
        preview_limit: PreviewLimit::TrailingLimit,
        limit_offset_comma: false,
        counter_update_last_insert_id: false,
        implicit_statement_boundary: None,
        maintenance: None,
        redact_template_leads: &[],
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
        two_part_relation_leads_with_database: false,
        redact_two_part_builtin_qualifiers: &[],
    };

    fn granted_disclosure() -> SqlDisclosure {
        // Test-only disclosure helper via public SqlDisclosure::at_publication on a synthetic engine.
        use crate::profile::*;
        use crate::*;

        const ID: EngineId = EngineId::from_static("advice-test");
        const KEY: crate::i18n::CatalogKey<'static> = crate::catalog_key!("collection.invalid_source");
        static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {
            mutating_function: |_| false,
            read_starts: &["SELECT"],
            side_effect_functions: &[],
            side_effect_family: |_| false,
            deny_advisory_function_names: false,
            deny_explain_pragma: false,
            deny_next_value_for: false,
        };
        static CONNECTION: ConnectionProfile = ConnectionProfile {
            display: ConnectionDisplay::STANDARD,
            selection_aliases: &[],
            connection_options: &[],
            default_database: "test",
            system_databases: &[],
            default_port: None,
            connection_security: None,
            session_advice: |_| None,
            connect: ConnectValues { choice: "Test", file: None, ssh: false, example: "", accepts: "" },
            session_actions: &[],
            session_id_format: SessionIdFormat::NativeId,
            validate_session_id: |_| Ok(()),
            validate_session_generation: None,
            waiting_state: "",
            validates_statements_on_server: false,
            server_read_statements: &["SELECT"],
            authentication: None,
            entra_allowed_host_suffixes: &[],
            azure_database_label: "",
            azure_resource_type: None,
            read_safety: &READ_SAFETY,
        };
        static PLAN: PlanProfile = PlanProfile {
            system_relation: |_, _, _| false,
            catalog_numbers: PlanCatalogNumbers { logical_table_row_estimates: false, parallel_settings: None },
            plan_work_threshold: |_| None,
            infer_unqualified_catalog_objects: false,
            date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
            parallel_worker_rows: None,
            plan_export_flavor_labels: &[],
            coverage_wording: PlanCoverageWording { generic_override: None, regular: None },
            leading_wildcard_advice: None,
            non_sargable_advice: |_| String::new(),
            statistics_advice: None,
            spill_advice: None,
            query_work: &PlanQueryWork::NONE,
            unsupported_format: None,
            deadlock_retry_detail: None,
            deadlock_limitation: None,
            dialect: &QuoteDoubleDialect,
            parent_advice_kinds: &[],
            table_dialects: &[],
            native_plan_extension: None,
            native_plan_save_label: "",
            native_plan_save_hint: "",
            at_prefixed_compiled_parameters: false,
            primary_key_size_note: None,
            distributed_query_workers: false,
            plans_may_be_generic: false,
            plan_omits_filter_predicates: false,
            supports_plan_trigger_timings: false,
            deadlock_key_lookup_uses_rcsi: false,
            deadlock_write_lock_hint_sql: "",
            has_uncosted_plan_sort_and_temp_steps: false,
            supports_memory_grant_feedback: false,
            nested_loop_conditions_support_cross_join_inference: false,
            redact_database_qualifiers: false,
            preserve_subplan_references: false,
            redact_function_to_two_parts: false,
            redact_parameter_type_schema: false,
            redact_xml_plan: false,
            plan_operators: &[],
            plan_text_labels: &[],
            plan_text_measures: &[],
            plan_trailing_metric_keys: &[],
            plan_json_keys: &[],
            plan_json_enums: &[],
            plan_prop_keys: &[],
            plan_prop_enums: &[],
            plan_fact_enums: &[],
            plan_fact_catalog_keys: &[],
        };
        static CATALOG: CatalogProfile = CatalogProfile {
            tables_dataset_proves_statistics_coverage: false,
            inactive_index_state: |_| IndexState::Active,
            hide_index: |_, _, _, _| None,
            unused_index_advice: |_, _| unreachable!(),
            change_setting: |_, _, _| unreachable!(),
            default_setting_values: &[],
            database_setting: |_, _, _| None,
            supports_online_rebuild: |_| false,
            refresh_statistics: |_, _| unreachable!(),
            index_advice_sources: |_, _| None,
            metadata_only_type_widening: |_, _, _, _| false,
            force_plan_sql: |_, _| None,
            is_large_value_column_type: |_| false,
            table_ddl: None,
            fk_type_affinity: |_| None,
        };
        static CAPABILITIES: CapabilityProfile = CapabilityProfile {
            capability_labels: &[],
            estimated_plans_label: KEY,
            advisor_strips_database_prefix: false,
            foreign_key_requires_backing_index: false,
            requires_native_index_definition: false,
            index_write_accounting: IndexWriteAccounting::Changes,
            uuid_storage: None,
            evidence_presentation: EvidenceValues {
                storage_about: "",
                storage_untimed: "",
                health_empty: "",
                generic_plan_context: "",
                statistics_freshness: StatisticsFreshness::Unavailable,
                statistics_absence_known: false,
                workload_windowed_by_default: false,
                deadlock_source: "",
                wait_history: "",
                deadlock_time_window: false,
                retained_actual_plans: false,
            },
            partition_tail: PartitionTail::Unsupported,
            constraint_validation: ConstraintValidation::Unsupported,
            cleanup_evidence: CleanupEvidence::FileLock,
            abilities: EngineAbilities {
                sessions: false,
                wait_sample: false,
                deadlocks: false,
                measures_runs: false,
                plan_estimates: false,
                writes: false,
                periods: false,
                last_actual_plan: false,
                operator_progress: false,
                sign_in: false,
            },
            refusals: &[],
            refusal_fallback: RefusalKeys { message: KEY, hint: None },
            online_index_ddl: OnlineIndexDdlKind::None,
            supports_vacuum_and_not_valid_constraints: false,
            check_support: CheckSupport {
                deadlocks: false,
                over_indexed: false,
                index_usage_or_filtered: false,
                scan_heavy: false,
                btree_duplicate_or_fk: false,
                stale_stats: false,
                config: false,
                server_posture: false,
                network_and_backup_posture: false,
                operational_signals: false,
                chatty_query: false,
                query_plans_or_regression: false,
                failing_query: false,
                large_rows_or_log_or_planning: false,
                untrusted_or_query_family: false,
            },
            preserves_generated_index_name_case: false,
            requires_sharding_for_index_catalog: false,
            counts_per_index_writes: false,
            foreign_keys_opt_in_per_connection: false,
            enforces_integer_column_bounds: false,
            tracks_heap_hot_updates: false,
            compresses_large_values_out_of_line: false,
            character_types_share_fk_text_family: false,
        };
        static REPORTING: ReportingProfile = ReportingProfile {
            unavailable_wait_categories: None,
            query_family_grouping: None,
            lock_history: |_| unreachable!(),
            integrity_history_note: None,
            statement_metrics: StatementMetricValues {
                planning: PlanningStep::Planning,
                planning_label: "",
                planning_setting: None,
                compilation_history: false,
                reads: ReadUnit::Pages,
                reads_label: "",
                write_rows: None,
                write_rows_label: None,
                lock_time: false,
                log: WriteLog::TransactionLog,
                log_name: "",
                log_label: "",
                missing_costs_note: None,
                errors_note: None,
                runtime_note: "",
                runtime_histogram_note: None,
                runtime_cache_note: None,
            },
            wait_sampling: None,
            signal_scope: |_, _| MeasurementScope::Database,
            native_readings: None,
            page_size_kb: None,
            limitation_keys: &[],
            wait_not_per_statement: |_, _| unreachable!(),
            missing_storage_latency_reason: |_, _, _| unreachable!(),
            missing_connection_signal_reason: |_| unreachable!(),
            missing_unfinished_runs_reason: |_, _, _| unreachable!(),
            workload_window_start_is_exact_reset: false,
            strips_bracketed_database_prefix: false,
            rounds_windowed_workload_to_intervals: false,
            statement_digests_reset_with_table_counters: false,
            per_node_index_usage_resets: false,
            counter_reset_basis: CounterResetBasis::ServerRestart,
            unknown_counter_start_key: |_| None,
            many_keys_phrase: |_| unreachable!(),
            bulk_insert_phrase: TextSpec { key: KEY, args: &[] },
            sequence_allocation_advice: |_| unreachable!(),
            deadlocks_keep_latest_only: false,
            unstable_query_guidance: UnstableQueryGuidance {
                verify_log_key: "",
                storage_wait_key: "",
                referenced_lock: ReferencedKeyLockKind::Shared,
                query_store_waits_only: false,
                can_log_slow_waits: false,
                storage_comparison: StorageWaitComparison::LogAndStorage,
            },
            connection_churn_spec: |_| None,
            failing_query_windowed_aborts_without_codes: false,
            replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
            replica_table_write_counters_unavailable: false,
            storage_file_grouping: StorageFileGrouping::NamedFiles,
            connection_slot_uses_processes: None,
            session_wait_reports_lock_type: false,
            idle_in_transaction_prevention_advice: TextSpec { key: KEY, args: &[] },
            reader_lock_rcsi_advice: None,
            blocking_head_kind: blocking_codes::default_head_state,
            blocking_lock_kind: blocking_codes::no_lock_kind,
            is_lock_wait_type: blocking_codes::no_wait_match,
            is_reader_lock_wait: blocking_codes::no_wait_match,
            wait_log_category_meaning: TextSpec { key: KEY, args: &[] },
            wait_log_category_gist: TextSpec { key: KEY, args: &[] },
            explain_aggregate_run_variation: false,
            compilation_recheck_directive: None,
            retains_statement_family_entries: false,
            monitoring_markers: &[],
            monitoring_prefixes: &[],
            monitoring_relation_prefix: None,
            unqualified_monitoring_relations: &[],
        };
        static PROFILE: Profile = Profile {
            id: &ID,
            debug_name: "AdviceTest",
            products: &[],
            connection: &CONNECTION,
            plan: &PLAN,
            grammar: &TEST_GRAMMAR,
            wire_sql_syntax: "test",
            catalog: &CATALOG,
            capabilities: &CAPABILITIES,
            reporting: &REPORTING,
        };
        let engine = Roster::new([&PROFILE], &[]).unwrap().require(&ID).unwrap();
        SqlDisclosure::at_publication(engine, &GrantAll)
    }

    #[test]
    fn advice_sql_renders_all_part_kinds_at_granted_and_redacted_levels() {
        let mut b = AdviceSql::builder();
        b.text("-- keep guidance comment\nALTER DATABASE ")
            .sensitive(SensitiveKind::DatabaseName, "canary_prod_db", AdviceIdentifierQuote::Engine)
            .text(" SET fillfactor = ")
            .number(85)
            .text(", memory = '")
            .size(4, AdviceSizeUnit::Gigabytes)
            .text("';\nCREATE INDEX ")
            .schema_object("ix_orders_status", AdviceIdentifierQuote::Engine)
            .text(" ON ")
            .qualified_object(&["public", "orders"], AdviceIdentifierQuote::Engine)
            .text(" (")
            .schema_object("status", AdviceIdentifierQuote::Engine)
            .text(") WHERE ")
            .expression("tenant = 'canary_expr_secret'")
            .text(" AND log_output = ")
            .value("canary_val_secret", AdviceLiteralStyle::Setting)
            .text(";");
        let advice = b.build();

        let granted = advice.render(granted_disclosure(), &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        assert_eq!(
            granted,
            "-- keep guidance comment\nALTER DATABASE \"canary_prod_db\" SET fillfactor = 85, memory = '4GB';\nCREATE INDEX \"ix_orders_status\" ON \"public\".\"orders\" (\"status\") WHERE tenant = 'canary_expr_secret' AND log_output = 'canary_val_secret';"
        );

        let redacted =
            advice.render(SqlDisclosure::redacted(&TEST_GRAMMAR), &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        assert_eq!(
            redacted,
            "-- keep guidance comment\nALTER DATABASE [database] SET fillfactor = 85, memory = '4GB';\nCREATE INDEX \"ix_orders_status\" ON \"public\".\"orders\" (\"status\") WHERE … AND log_output = ?;"
        );
        for canary in ["canary_prod_db", "canary_expr_secret", "canary_val_secret"] {
            assert!(!redacted.contains(canary), "redacted advice leaked {canary}: {redacted}");
        }
    }

    #[test]
    fn advice_sql_refuses_bad_identifiers_wholly_and_rejects_legacy_string_wire_form() {
        for bad in ["", "bad\0name", "bad\nGO\nDROP", "bad\u{202E}bidi", &"a".repeat(MAX_ADVICE_IDENTIFIER_BYTES + 1)] {
            let mut b = AdviceSql::builder();
            b.text("ANALYZE ").schema_object(bad, AdviceIdentifierQuote::Engine).text(";");
            let advice = b.build();
            assert!(
                advice.render(granted_disclosure(), &QuoteDoubleDialect, &TEST_GRAMMAR).is_err(),
                "must refuse invalid schema identifier {bad:?}"
            );
            assert!(
                advice.render(SqlDisclosure::redacted(&TEST_GRAMMAR), &QuoteDoubleDialect, &TEST_GRAMMAR).is_err(),
                "must refuse invalid schema identifier {bad:?} even at redacted level"
            );

            let mut sb = AdviceSql::builder();
            sb.text("ALTER DATABASE ")
                .sensitive(SensitiveKind::DatabaseName, bad, AdviceIdentifierQuote::Engine)
                .text(";");
            let sadvice = sb.build();
            assert!(
                sadvice.render(granted_disclosure(), &QuoteDoubleDialect, &TEST_GRAMMAR).is_err(),
                "must refuse invalid sensitive identifier {bad:?}"
            );
            assert!(
                sadvice.render(SqlDisclosure::redacted(&TEST_GRAMMAR), &QuoteDoubleDialect, &TEST_GRAMMAR).is_err(),
                "must refuse invalid sensitive identifier {bad:?} even at redacted level"
            );
        }

        // Saved/wire format must be typed parts, never a bare string.
        assert!(serde_json::from_str::<AdviceSql>("\"VACUUM ANALYZE;\"").is_err());
        assert!(serde_json::from_str::<SuggestedSql>("\"VACUUM ANALYZE;\"").is_err());

        let typed = SuggestedSql::static_advice("VACUUM ANALYZE;");
        let wire = serde_json::to_string(&typed).unwrap();
        assert!(wire.contains("\"parts\""), "wire form must carry typed parts: {wire}");
        assert_eq!(serde_json::from_str::<SuggestedSql>(&wire).unwrap(), typed);
    }
}
