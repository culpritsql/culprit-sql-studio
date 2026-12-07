//! Typed product-generated SQL advice rendered directly from typed parts under an explicit disclosure policy.
//!
//! Product-authored advice SQL never passes through the statement redactor. Every dynamic piece is carried
//! with its semantic kind so rendering at the granted level uses the engine's quoter and rendering at the
//! redacted level preserves product text and schema-object identifiers while masking sensitive identifiers,
//! user-derived expressions, and user-derived values.

use std::borrow::Cow;
use std::cell::RefCell;

use serde::{Deserialize, Serialize, Serializer};
use ts_rs::TS;

use crate::Result;
use crate::dialect::{Dialect, GrammarProfile, Online, SettingTextLiteral, strip_direction};
use crate::disclosure::SqlDisclosure;
use crate::engine::EngineId;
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

/// Explicit disclosure level required whenever product advice SQL is rendered or redacted.
///
/// There is no default: callers must pass either an explicit [`SqlDisclosure`] or an explicit
/// [`AdviceDisclosure`] level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdviceDisclosure {
    Granted,
    Redacted,
}

impl AdviceDisclosure {
    pub const fn allows_original(self) -> bool {
        matches!(self, Self::Granted)
    }
}

impl From<SqlDisclosure> for AdviceDisclosure {
    fn from(policy: SqlDisclosure) -> Self {
        if policy.allows_original() { Self::Granted } else { Self::Redacted }
    }
}

/// Engine target and disclosure level for the ONE front-door presentation function.
#[derive(Clone, Copy)]
pub struct AdvicePresentation {
    pub disclosure: AdviceDisclosure,
    pub dialect: &'static dyn Dialect,
    pub grammar: &'static GrammarProfile,
}

impl AdvicePresentation {
    pub fn new(
        disclosure: impl Into<AdviceDisclosure>,
        dialect: &'static dyn Dialect,
        grammar: &'static GrammarProfile,
    ) -> Self {
        Self { disclosure: disclosure.into(), dialect, grammar }
    }

    pub fn granted(dialect: &'static dyn Dialect, grammar: &'static GrammarProfile) -> Self {
        Self { disclosure: AdviceDisclosure::Granted, dialect, grammar }
    }

    pub fn redacted(dialect: &'static dyn Dialect, grammar: &'static GrammarProfile) -> Self {
        Self { disclosure: AdviceDisclosure::Redacted, dialect, grammar }
    }
}

/// Structured target table for product-generated advice SQL.
#[derive(Clone, Copy, Debug)]
pub enum AdviceRelation<'a> {
    /// Unqualified relation name (`orders`).
    Table(&'a str),
    /// Schema- or database-qualified relation (`schema`, `table`).
    Qualified { schema: &'a str, table: &'a str },
    /// Arbitrary dot-separated relation components (e.g. `[database, schema, table]`).
    Parts(&'a [&'a str]),
}

/// Structured index specification for product-generated `CREATE INDEX` advice SQL.
pub struct NewIndexSpec<'a> {
    pub target: AdviceRelation<'a>,
    pub unique: bool,
    pub name: &'a str,
    pub keys: &'a [String],
    pub include: &'a [String],
    pub filter: Option<&'a str>,
    pub online: Online,
}

/// Typed setting value for product-generated configuration SQL.
///
/// Product-chosen constants, numbers, and sizes stay visible at the redacted disclosure level;
/// snapshot- or user-derived values are masked to `?`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingValue<'a> {
    /// Static product-chosen setting text (`"ON"`, `"off"`, `"WAL"`, `"16MB"`, `"5000ms"`).
    Static(&'static str),
    /// Product-computed integer recommendation (`1`, `50`, `4096`).
    ProductNumber(i64),
    /// Product-computed size recommendation with a closed unit (`4GB`, `64MB`, `256kB`).
    ProductSize(u64, AdviceSizeUnit),
    /// Snapshot- or user-derived literal value (quoted at granted level, `?` at redacted level).
    UserDerived(Cow<'a, str>),
}

impl<'a> SettingValue<'a> {
    pub const fn static_str(value: &'static str) -> Self {
        Self::Static(value)
    }

    pub const fn number(value: i64) -> Self {
        Self::ProductNumber(value)
    }

    pub const fn size(value: u64, unit: AdviceSizeUnit) -> Self {
        Self::ProductSize(value, unit)
    }

    pub fn user(value: impl Into<Cow<'a, str>>) -> Self {
        Self::UserDerived(value.into())
    }

    /// Human-readable representation for catalog message parameters (prose wording, not SQL).
    pub fn display_text(&self) -> Cow<'a, str> {
        match self {
            Self::Static(s) => Cow::Borrowed(s),
            Self::ProductNumber(n) => Cow::Owned(n.to_string()),
            Self::ProductSize(v, u) => Cow::Owned(format!("{v}{}", u.suffix())),
            Self::UserDerived(s) => s.clone(),
        }
    }
}

/// Front-door JSON payload already serialized through the ONE advice presentation function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct PresentedJson(pub serde_json::Value);

struct PresentationFrame {
    current: Option<AdvicePresentation>,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
}

thread_local! {
    static PRESENTATION_STACK: RefCell<Vec<PresentationFrame>> = const { RefCell::new(Vec::new()) };
}

struct PresentationGuard;

impl Drop for PresentationGuard {
    fn drop(&mut self) {
        PRESENTATION_STACK.with(|stack| {
            stack.borrow_mut().pop();
        });
    }
}

/// Active front-door presentation state for the current serialization scope.
#[derive(Clone, Copy)]
pub enum ActivePresentation {
    Target(AdvicePresentation),
    Unscoped,
}

/// Read the active front-door presentation state, if any.
pub fn active_presentation_state() -> Option<ActivePresentation> {
    PRESENTATION_STACK.with(|stack| {
        stack.borrow().last().map(|frame| match frame.current {
            Some(target) => ActivePresentation::Target(target),
            None => ActivePresentation::Unscoped,
        })
    })
}

/// Read the active front-door presentation target, if any.
pub fn active_presentation() -> Option<AdvicePresentation> {
    PRESENTATION_STACK.with(|stack| stack.borrow().last().and_then(|frame| frame.current))
}

/// Execute `f` with `target` installed as the active front-door presentation context.
pub fn with_presentation<R>(target: AdvicePresentation, f: impl FnOnce() -> R) -> R {
    with_presentation_map(target, Vec::new(), f)
}

/// Execute `f` with a default target plus per-engine targets for multi-engine containers
/// (such as reports containing plans or warehouse artifact batches).
pub fn with_presentation_map<R>(
    default: AdvicePresentation,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
    f: impl FnOnce() -> R,
) -> R {
    with_optional_presentation_map(Some(default), by_engine, f)
}

fn with_optional_presentation_map<R>(
    default: Option<AdvicePresentation>,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
    f: impl FnOnce() -> R,
) -> R {
    PRESENTATION_STACK.with(|stack| {
        stack.borrow_mut().push(PresentationFrame { current: default, by_engine });
    });
    let _guard = PresentationGuard;
    f()
}

/// Temporarily switch the active presentation target to `engine` if the enclosing presentation map
/// registered one, otherwise keep the current frame unchanged.
pub(crate) fn with_engine_presentation<R>(engine: &EngineId, f: impl FnOnce() -> R) -> R {
    let override_target = PRESENTATION_STACK.with(|stack| {
        let borrow = stack.borrow();
        let top = borrow.last()?;
        top.by_engine.iter().find(|(id, _)| id == engine).map(|(_, target)| (*target, top.by_engine.clone()))
    });
    match override_target {
        Some((target, map)) => with_presentation_map(target, map, f),
        None => f(),
    }
}

/// The ONE presentation function for product-generated [`AdviceSql`].
pub fn present_advice(
    sql: &AdviceSql,
    disclosure: impl Into<AdviceDisclosure>,
    dialect: &dyn Dialect,
    grammar: &GrammarProfile,
) -> Result<String> {
    sql.render(disclosure, dialect, grammar)
}

/// The ONE presentation function for [`SuggestedSql`] (product advice or user/engine statement).
pub fn present_suggested(
    sql: &SuggestedSql,
    disclosure: impl Into<AdviceDisclosure>,
    dialect: &dyn Dialect,
    grammar: &GrammarProfile,
) -> Result<String> {
    sql.render(disclosure, dialect, grammar)
}

/// Serialize a front-door JSON value through the ONE advice presentation function.
pub fn present_json_value<T: Serialize + ?Sized>(
    value: &T,
    target: AdvicePresentation,
) -> Result<serde_json::Value> {
    present_json_value_with_map(value, target, Vec::new())
}

/// Serialize a front-door JSON value with per-engine presentation targets.
pub fn present_json_value_with_map<T: Serialize + ?Sized>(
    value: &T,
    default: AdvicePresentation,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
) -> Result<serde_json::Value> {
    with_presentation_map(default, by_engine, || {
        serde_json::to_value(value).map_err(|_| crate::invalid_source())
    })
}

/// Serialize a front-door JSON string through the ONE advice presentation function.
pub fn present_json_string<T: Serialize + ?Sized>(value: &T, target: AdvicePresentation) -> Result<String> {
    present_json_string_with_map(value, target, Vec::new())
}

/// Serialize a front-door JSON string with per-engine presentation targets.
pub fn present_json_string_with_map<T: Serialize + ?Sized>(
    value: &T,
    default: AdvicePresentation,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
) -> Result<String> {
    with_presentation_map(default, by_engine, || {
        serde_json::to_string(value).map_err(|_| crate::invalid_source())
    })
}

/// Serialize a pretty-printed front-door JSON string through the ONE advice presentation function.
pub fn present_json_pretty_with_map<T: Serialize + ?Sized>(
    value: &T,
    default: AdvicePresentation,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
) -> Result<String> {
    with_presentation_map(default, by_engine, || {
        serde_json::to_string_pretty(value).map_err(|_| crate::invalid_source())
    })
}

/// Build per-engine presentation targets from an admitted [`crate::Roster`] at `disclosure`.
pub fn presentation_map_for_roster(
    roster: &crate::Roster,
    disclosure: impl Into<AdviceDisclosure>,
) -> Vec<(EngineId, AdvicePresentation)> {
    let disclosure = disclosure.into();
    roster
        .engines()
        .map(|engine| (engine.id(), AdvicePresentation::new(disclosure, engine.dialect(), engine.grammar())))
        .collect()
}

/// Serialize a front-door JSON value using `default_engine` as the default dialect/grammar and
/// `roster` to resolve any nested plans or records from other admitted engines.
pub fn present_json_for_engine<T: Serialize + ?Sized>(
    value: &T,
    default_engine: crate::Engine,
    roster: &crate::Roster,
    disclosure: impl Into<AdviceDisclosure>,
) -> Result<serde_json::Value> {
    let disclosure = disclosure.into();
    let default = AdvicePresentation::new(disclosure, default_engine.dialect(), default_engine.grammar());
    present_json_value_with_map(value, default, presentation_map_for_roster(roster, disclosure))
}

/// Serialize a front-door JSON value whose engine owner(s) are declared via [`crate::EngineOwners`].
///
/// Admits every referenced engine against `roster`. When the value references a single unique
/// engine, that engine becomes the default presentation target; when it references zero or multiple
/// distinct engines, nested engine-tagged values use their own engine from `roster` and any
/// unscoped advice fails closed.
pub fn present_json_for_owners<T: Serialize + crate::EngineOwners<EngineId> + ?Sized>(
    value: &T,
    roster: &crate::Roster,
    disclosure: impl Into<AdviceDisclosure>,
) -> Result<serde_json::Value> {
    roster.admit_value(value)?;
    let claims = crate::OwnerVisitor::collect(value).map_err(|_| crate::invalid_source())?;
    let disclosure = disclosure.into();
    let default = match claims.owners() {
        [only] => {
            let engine = roster.require(only)?;
            Some(AdvicePresentation::new(disclosure, engine.dialect(), engine.grammar()))
        }
        _ => None,
    };
    let by_engine = presentation_map_for_roster(roster, disclosure);
    with_optional_presentation_map(default, by_engine, || {
        serde_json::to_value(value).map_err(|_| crate::invalid_source())
    })
}

/// Ordered typed parts forming product-authored advice SQL.
///
/// Never constructible from a dynamic `String` or `&str`, never implements `Display` or `Deref`,
/// and serializes as a typed JSON object (`{"parts": [...]}`) in saved/wire form. Inside a
/// front-door [`with_presentation`] scope it serializes as rendered SQL text via [`present_advice`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, TS, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct AdviceSql {
    parts: Vec<AdvicePart>,
}

impl Serialize for AdviceSql {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match active_presentation_state() {
            Some(ActivePresentation::Target(target)) => {
                let rendered = present_advice(self, target.disclosure, target.dialect, target.grammar)
                    .map_err(serde::ser::Error::custom)?;
                return serializer.serialize_str(&rendered);
            }
            Some(ActivePresentation::Unscoped) => {
                return Err(serde::ser::Error::custom("unscoped advice sql in front-door presentation"));
            }
            None => {}
        }
        #[derive(Serialize)]
        struct Wire<'a> {
            parts: &'a [AdvicePart],
        }
        Wire { parts: &self.parts }.serialize(serializer)
    }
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
    pub fn render(
        &self,
        policy: impl Into<AdviceDisclosure>,
        dialect: &dyn Dialect,
        grammar: &GrammarProfile,
    ) -> Result<String> {
        let disclosure = policy.into();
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
                    if disclosure.allows_original() {
                        out.push_str(&rendered);
                    } else {
                        out.push_str(sensitive.sql_placeholder());
                    }
                }
                AdvicePart::UserExpression { text } => {
                    if text.len() > MAX_ADVICE_EXPRESSION_BYTES || text.contains('\0') {
                        return Err(crate::invalid_source());
                    }
                    if disclosure.allows_original() {
                        out.push_str(text);
                    } else {
                        out.push_str(&crate::sql::redact_expression_for_grammar(text, grammar));
                    }
                }
                AdvicePart::UserValue { value, style } => {
                    if value.len() > MAX_ADVICE_VALUE_BYTES {
                        return Err(crate::invalid_source());
                    }
                    if disclosure.allows_original() {
                        out.push_str(&render_literal(value, *style, grammar)?);
                    } else {
                        out.push('?');
                    }
                }
            }
        }
        Ok(out)
    }

    /// Scrub sensitive identifiers, user expressions, and user values in place so redacted wire
    /// JSON retains zero canary bytes. Idempotent and fail-closed on malformed identifiers.
    pub fn redact(
        &self,
        policy: impl Into<AdviceDisclosure>,
        dialect: &dyn Dialect,
        grammar: &GrammarProfile,
    ) -> Result<Self> {
        let disclosure = policy.into();
        if disclosure.allows_original() {
            return Ok(self.clone());
        }
        let mut parts = Vec::with_capacity(self.parts.len());
        for part in &self.parts {
            match part {
                AdvicePart::Product { .. } | AdvicePart::ProductNumber { .. } | AdvicePart::ProductSize { .. } => {
                    parts.push(part.clone());
                }
                AdvicePart::SchemaObject { name, quote } => {
                    render_identifier(name, *quote, dialect, grammar)?;
                    parts.push(part.clone());
                }
                AdvicePart::SensitiveIdentifier { sensitive, value, quote } => {
                    render_identifier(value, *quote, dialect, grammar)?;
                    parts.push(AdvicePart::product(sensitive.sql_placeholder()));
                }
                AdvicePart::UserExpression { text } => {
                    if text.len() > MAX_ADVICE_EXPRESSION_BYTES || text.contains('\0') {
                        return Err(crate::invalid_source());
                    }
                    parts.push(AdvicePart::user_expression(crate::sql::redact_expression_for_grammar(text, grammar)));
                }
                AdvicePart::UserValue { value, .. } => {
                    if value.len() > MAX_ADVICE_VALUE_BYTES {
                        return Err(crate::invalid_source());
                    }
                    parts.push(AdvicePart::product("?"));
                }
            }
        }
        Ok(Self { parts })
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

    /// Push a dot-qualified relation reference obeying N1/N2/N3 grammar rules:
    /// - 3+ components: leading components before the last two are database/server qualifiers (`SensitiveKind::DatabaseName`).
    /// - 2 components on grammars with `two_part_relation_leads_with_database`: the leading component is
    ///   `SensitiveKind::DatabaseName` unless it appears in `redact_two_part_builtin_qualifiers` (e.g. SQLite `main`/`temp`).
    /// - All schema-object components (schema, table, index) use `SchemaObject`.
    pub fn qualified_relation(
        &mut self,
        components: &[&str],
        grammar: &GrammarProfile,
        quote: AdviceIdentifierQuote,
    ) -> &mut Self {
        let non_empty: Vec<&str> = components.iter().copied().filter(|c| !c.is_empty()).collect();
        if non_empty.is_empty() {
            self.parts.push(AdvicePart::schema_object(String::new(), quote));
            return self;
        }
        let len = non_empty.len();
        for (idx, &component) in non_empty.iter().enumerate() {
            if idx > 0 {
                self.parts.push(AdvicePart::product("."));
            }
            let is_sensitive_qualifier = if len >= 3 {
                idx < len - 2
            } else if len == 2 && idx == 0 && grammar.two_part_relation_leads_with_database {
                !grammar.redact_two_part_builtin_qualifiers.iter().any(|b| b.eq_ignore_ascii_case(component))
            } else {
                false
            };
            if is_sensitive_qualifier {
                self.parts.push(AdvicePart::sensitive(SensitiveKind::DatabaseName, component, quote));
            } else {
                self.parts.push(AdvicePart::schema_object(component, quote));
            }
        }
        self
    }

    /// Push a structured [`AdviceRelation`] obeying the grammar's N1/N2/N3 rules.
    pub fn relation(
        &mut self,
        relation: AdviceRelation<'_>,
        grammar: &GrammarProfile,
        quote: AdviceIdentifierQuote,
    ) -> &mut Self {
        match relation {
            AdviceRelation::Table(table) => self.schema_object(table, quote),
            AdviceRelation::Qualified { schema, table } => self.qualified_relation(&[schema, table], grammar, quote),
            AdviceRelation::Parts(parts) => self.qualified_relation(parts, grammar, quote),
        }
    }

    /// Push index key columns (handling trailing `DESC`, and explicit `ASC` when `force_order` is set).
    pub fn index_keys(&mut self, keys: &[String], force_order: bool, quote: AdviceIdentifierQuote) -> &mut Self {
        let asc = if force_order { " ASC" } else { "" };
        for (idx, key) in keys.iter().enumerate() {
            if idx > 0 {
                self.text(", ");
            }
            let name = strip_direction(key);
            let descending =
                if force_order { key.to_ascii_uppercase().ends_with(" DESC") } else { name.len() != key.len() };
            let direction = if descending { " DESC" } else { asc };
            self.schema_object(name, quote);
            self.text(direction);
        }
        self
    }

    /// Push `INCLUDE (...)` clause for columns not already present in `keys`.
    pub fn index_include(
        &mut self,
        keys: &[String],
        include: &[String],
        quote: AdviceIdentifierQuote,
    ) -> &mut Self {
        let mut count = 0usize;
        for col in include {
            if keys.iter().any(|k| k.eq_ignore_ascii_case(col)) {
                continue;
            }
            if count == 0 {
                self.text("\n    INCLUDE (");
            } else {
                self.text(", ");
            }
            self.schema_object(col, quote);
            count += 1;
        }
        if count > 0 {
            self.text(")");
        }
        self
    }

    /// Push a typed [`SettingValue`] formatted with standard engine setting literal rules
    /// (unsigned decimals unquoted, product text/sizes single-quoted, user values masked to `?`).
    pub fn setting_value_literal(&mut self, value: &SettingValue<'_>) -> &mut Self {
        match value {
            SettingValue::Static(s) => {
                if is_unsigned_decimal_text(s) {
                    self.text(s);
                } else {
                    self.text("'").text(s).text("'");
                }
            }
            SettingValue::ProductNumber(n) => {
                self.number(*n);
            }
            SettingValue::ProductSize(v, u) => {
                self.text("'").size(*v, *u).text("'");
            }
            SettingValue::UserDerived(s) => {
                self.value(s.as_ref(), AdviceLiteralStyle::Setting);
            }
        }
        self
    }

    /// Push a typed [`SettingValue`] always wrapped in single quotes (Yugabyte `ALTER DATABASE ... SET`).
    pub fn setting_value_quoted(&mut self, value: &SettingValue<'_>) -> &mut Self {
        match value {
            SettingValue::Static(s) => {
                self.text("'").text(s).text("'");
            }
            SettingValue::ProductNumber(n) => {
                self.text("'").number(*n).text("'");
            }
            SettingValue::ProductSize(v, u) => {
                self.text("'").size(*v, *u).text("'");
            }
            SettingValue::UserDerived(s) => {
                self.value(s.as_ref(), AdviceLiteralStyle::String);
            }
        }
        self
    }

    /// Push a typed [`SettingValue`] for SQLite `PRAGMA name = value;` (product constants unquoted).
    pub fn setting_value_pragma(&mut self, value: &SettingValue<'_>) -> &mut Self {
        match value {
            SettingValue::Static(s) => {
                self.text(s);
            }
            SettingValue::ProductNumber(n) => {
                self.number(*n);
            }
            SettingValue::ProductSize(v, u) => {
                self.size(*v, *u);
            }
            SettingValue::UserDerived(s) => {
                self.value(s.as_ref(), AdviceLiteralStyle::Setting);
            }
        }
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
/// Serializes as a tagged JSON object in saved/wire form, refusing legacy bare strings. Inside a
/// front-door [`with_presentation`] scope it serializes as rendered SQL text via [`present_suggested`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, TS, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum SuggestedSql {
    Advice(AdviceSql),
    Statement { text: String, source: StatementSqlSource },
}

impl Serialize for SuggestedSql {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match active_presentation_state() {
            Some(ActivePresentation::Target(target)) => {
                let rendered = present_suggested(self, target.disclosure, target.dialect, target.grammar)
                    .map_err(serde::ser::Error::custom)?;
                return serializer.serialize_str(&rendered);
            }
            Some(ActivePresentation::Unscoped) => {
                return Err(serde::ser::Error::custom("unscoped suggested sql in front-door presentation"));
            }
            None => {}
        }
        #[derive(Serialize)]
        #[serde(tag = "kind", rename_all = "kebab-case")]
        enum Wire<'a> {
            Advice { parts: &'a [AdvicePart] },
            Statement { text: &'a str, source: StatementSqlSource },
        }
        let wire = match self {
            Self::Advice(sql) => Wire::Advice { parts: &sql.parts },
            Self::Statement { text, source } => Wire::Statement { text, source: *source },
        };
        wire.serialize(serializer)
    }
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

    pub fn render(
        &self,
        policy: impl Into<AdviceDisclosure>,
        dialect: &dyn Dialect,
        grammar: &GrammarProfile,
    ) -> Result<String> {
        let disclosure = policy.into();
        match self {
            Self::Advice(sql) => sql.render(disclosure, dialect, grammar),
            Self::Statement { text, .. } => {
                if disclosure.allows_original() {
                    Ok(text.clone())
                } else {
                    Ok(crate::sql::redact_sql_for_grammar(text, grammar))
                }
            }
        }
    }

    /// Scrub sensitive data in place so redacted wire JSON carries zero canary bytes.
    pub fn redact(
        &self,
        policy: impl Into<AdviceDisclosure>,
        dialect: &dyn Dialect,
        grammar: &GrammarProfile,
    ) -> Result<Self> {
        let disclosure = policy.into();
        if disclosure.allows_original() {
            return Ok(self.clone());
        }
        match self {
            Self::Advice(sql) => Ok(Self::Advice(sql.redact(disclosure, dialect, grammar)?)),
            Self::Statement { text, source } => {
                Ok(Self::Statement { text: crate::sql::redact_sql_for_grammar(text, grammar), source: *source })
            }
        }
    }
}

fn is_unsigned_decimal_text(value: &str) -> bool {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    !(whole.is_empty() && fraction.is_empty()) && whole.bytes().chain(fraction.bytes()).all(|c| c.is_ascii_digit())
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

    const fn test_grammar(
        two_part_relation_leads_with_database: bool,
        redact_two_part_builtin_qualifiers: &'static [&'static str],
    ) -> GrammarProfile {
        GrammarProfile {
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
            two_part_relation_leads_with_database,
            redact_two_part_builtin_qualifiers,
        }
    }

    static TEST_GRAMMAR: GrammarProfile = test_grammar(false, &[]);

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
            plan_ident_keep_parts: 2,
            plan_text_syntax: 0,
            plan_sensitive_operators: &[],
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

    #[test]
    fn advice_sql_redact_is_idempotent_zero_canary_and_presentation_switches_wire_to_string() {
        let mut b = AdviceSql::builder();
        b.text("ALTER DATABASE ")
            .sensitive(SensitiveKind::DatabaseName, "canary_secret_db", AdviceIdentifierQuote::Engine)
            .text(" SET log_output = ")
            .setting_value_literal(&SettingValue::user("canary_secret_val"))
            .text(" /* ")
            .setting_value_literal(&SettingValue::size(64, AdviceSizeUnit::Megabytes))
            .text(" */;");
        let advice = b.build();

        let redacted_once = advice.redact(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        let redacted_twice =
            redacted_once.redact(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        assert_eq!(redacted_once, redacted_twice, "AdviceSql::redact must be idempotent");
        let wire = serde_json::to_string(&redacted_once).unwrap();
        assert!(!wire.contains("canary_secret_db") && !wire.contains("canary_secret_val"), "wire leaked: {wire}");

        let rendered_from_redacted =
            redacted_once.render(AdviceDisclosure::Granted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        assert_eq!(rendered_from_redacted, "ALTER DATABASE [database] SET log_output = ? /* '64MB' */;");

        // Presentation wrapper renders SQL as JSON string while default serialization keeps typed wire form.
        let suggested = SuggestedSql::advice(advice);
        let wire_val = serde_json::to_value(&suggested).unwrap();
        assert!(wire_val.is_object(), "default wire form must be object: {wire_val}");
        let presented_granted = present_json_value(
            &suggested,
            AdvicePresentation::granted(&QuoteDoubleDialect, &TEST_GRAMMAR),
        )
        .unwrap();
        assert_eq!(
            presented_granted,
            serde_json::Value::String(
                "ALTER DATABASE \"canary_secret_db\" SET log_output = 'canary_secret_val' /* '64MB' */;".into()
            )
        );
        let presented_redacted = present_json_value(
            &suggested,
            AdvicePresentation::redacted(&QuoteDoubleDialect, &TEST_GRAMMAR),
        )
        .unwrap();
        assert_eq!(
            presented_redacted,
            serde_json::Value::String("ALTER DATABASE [database] SET log_output = ? /* '64MB' */;".into())
        );
    }

    #[test]
    fn qualified_relation_obeys_two_part_database_grammar_and_builtin_qualifiers() {
        static TWO_PART_DB_GRAMMAR: GrammarProfile = test_grammar(true, &["main", "temp"]);
        let mut user_db = AdviceSql::builder();
        user_db.qualified_relation(&["canary_db", "orders"], &TWO_PART_DB_GRAMMAR, AdviceIdentifierQuote::Engine);
        let user_db = user_db.build();
        assert_eq!(
            user_db.render(AdviceDisclosure::Granted, &QuoteDoubleDialect, &TWO_PART_DB_GRAMMAR).unwrap(),
            "\"canary_db\".\"orders\""
        );
        assert_eq!(
            user_db.render(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TWO_PART_DB_GRAMMAR).unwrap(),
            "[database].\"orders\""
        );

        let mut builtin_db = AdviceSql::builder();
        builtin_db.qualified_relation(&["main", "orders"], &TWO_PART_DB_GRAMMAR, AdviceIdentifierQuote::Engine);
        let builtin_db = builtin_db.build();
        assert_eq!(
            builtin_db.render(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TWO_PART_DB_GRAMMAR).unwrap(),
            "\"main\".\"orders\""
        );

        let mut three_part = AdviceSql::builder();
        three_part.qualified_relation(&["canary_db", "dbo", "orders"], &TEST_GRAMMAR, AdviceIdentifierQuote::Engine);
        let three_part = three_part.build();
        assert_eq!(
            three_part.render(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap(),
            "[database].\"dbo\".\"orders\""
        );
    }
}
