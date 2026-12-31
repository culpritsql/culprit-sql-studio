//! Typed product-generated SQL advice rendered directly from typed parts under an explicit disclosure policy.
//!
//! Product-authored advice SQL never passes through the statement redactor. Every dynamic piece is carried
//! with its semantic kind, so the engine's quoter writes every name and rendering at the redacted level masks the
//! values in user-derived expressions.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use serde::{Deserialize, Serialize, Serializer};
use ts_rs::TS;

use crate::Result;
use crate::dialect::{Dialect, GrammarProfile, Online, SettingTextLiteral, strip_asc_desc};
use crate::disclosure::SqlDisclosure;
use crate::engine::EngineId;
use crate::i18n::{MessageValue, MessageWord};

/// Maximum UTF-8 byte length accepted for an identifier rendered into product advice SQL.
pub const MAX_ADVICE_IDENTIFIER_BYTES: usize = 1024;
/// Maximum UTF-8 byte length accepted for a user-derived literal value rendered into product advice SQL.
pub const MAX_ADVICE_VALUE_BYTES: usize = 4096;
/// Maximum UTF-8 byte length accepted for a user-derived SQL expression rendered into product advice SQL.
pub const MAX_ADVICE_EXPRESSION_BYTES: usize = 65_536;
/// Shared wire and presentation limits for one typed advice statement.
const MAX_ADVICE_PARTS: usize = 2048;
const MAX_ADVICE_TOTAL_BYTES: usize = 256 * 1024;
/// Maximum decimal digit length accepted for an unquoted unsigned integer identifier or value.
const MAX_UNSIGNED_DIGITS: usize = 20;

/// A static product-authored SQL fragment declared inside an engine's portable fragment registry.
///
/// Constructible only through [`crate::declare_advice_fragments!`], which simultaneously defines
/// the constant and includes it in that engine's static [`AdviceFragmentSet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdviceFragment {
    text: &'static str,
}

impl AdviceFragment {
    #[doc(hidden)]
    pub const fn __from_registry(text: &'static str) -> Self {
        Self { text }
    }

    pub const fn as_str(self) -> &'static str {
        self.text
    }

    pub const fn is_empty(self) -> bool {
        self.text.is_empty()
    }
}

/// Closed set of static product-authored SQL fragments owned by one engine.
#[derive(Clone, Copy, Debug)]
pub struct AdviceFragmentSet {
    groups: &'static [&'static [AdviceFragment]],
    changes_no_data: &'static [AdviceFragment],
}

impl AdviceFragmentSet {
    pub const EMPTY: Self = Self { groups: &[], changes_no_data: &[] };

    pub const fn new(groups: &'static [&'static [AdviceFragment]]) -> Self {
        Self { groups, changes_no_data: &[] }
    }

    /// The fragments that begin a statement which also works on a replica: it reads, ends a session, or changes a
    /// setting of the server itself.
    pub const fn changing_no_data(self, fragments: &'static [AdviceFragment]) -> Self {
        Self { changes_no_data: fragments, ..self }
    }

    pub fn fragments(self) -> impl Iterator<Item = AdviceFragment> {
        self.groups.iter().flat_map(|group| group.iter().copied())
    }

    /// Whether the statement has to run where the database can be written to.
    pub fn changes_data(self, sql: &AdviceSql) -> bool {
        !sql.parts().iter().any(|part| match part {
            AdvicePart::Product { text } => {
                self.changes_no_data.iter().any(|fragment| fragment.as_str() == text.as_str())
            }
            _ => false,
        })
    }

    /// Return the checked-in static [`AdviceFragment`] byte-equal to `candidate`, if registered.
    pub fn intern(self, candidate: &str) -> Option<AdviceFragment> {
        for group in self.groups {
            for &fragment in *group {
                if fragment.text == candidate {
                    return Some(fragment);
                }
            }
        }
        None
    }

    pub fn contains_str(self, candidate: &str) -> bool {
        self.intern(candidate).is_some()
    }

    pub fn contains(self, fragment: AdviceFragment) -> bool {
        self.intern(fragment.text).is_some()
    }

    pub fn is_empty(self) -> bool {
        self.groups.iter().all(|g| g.is_empty())
    }
}

/// Declare a closed list of static [`AdviceFragment`] constants and their table together so every
/// fragment constant an engine portable crate defines is registered in that engine's fragment set.
#[macro_export]
macro_rules! declare_advice_fragments {
    (
        $vis:vis const $table:ident : &[AdviceFragment] = {
            $( $name:ident => $lit:literal ),* $(,)?
        };
    ) => {
        $(
            $vis const $name: $crate::AdviceFragment = $crate::AdviceFragment::__from_registry($lit);
        )*
        $vis const $table: &[$crate::AdviceFragment] = &[
            $( $name ),*
        ];
    };
}

/// Engine-owned table DDL reconstruction fragments. Every field is a registered [`AdviceFragment`]
/// from the engine's portable crate.
#[derive(Clone, Copy, Debug)]
pub struct TableDdlSyntax {
    pub create_table: AdviceFragment,
    pub open_body: AdviceFragment,
    pub col_sep: AdviceFragment,
    pub col_indent: AdviceFragment,
    pub not_null: AdviceFragment,
    pub null_kw: AdviceFragment,
    pub default_kw: AdviceFragment,
    pub constraint_kw: AdviceFragment,
    pub primary_key_open: AdviceFragment,
    pub foreign_key_open: AdviceFragment,
    pub references_kw: AdviceFragment,
    pub close_body: AdviceFragment,
    pub create_kw: AdviceFragment,
    pub unique_kw: AdviceFragment,
    pub index_kw: AdviceFragment,
    pub on_kw: AdviceFragment,
    pub include_open: AdviceFragment,
    pub where_kw: AdviceFragment,
    /// `[nonclustered, clustered]` keywords inserted before `INDEX `. `None` emits no extra keyword.
    pub clustering_keywords: [Option<AdviceFragment>; 2],
}

/// Engine-owned syntax fragments used by portable advice builders. Generic code holds no SQL
/// fragment text; every fragment comes from the engine's portable registry.
#[derive(Clone, Copy, Debug)]
pub struct AdviceSyntax {
    pub dot: AdviceFragment,
    pub space: AdviceFragment,
    pub comma_space: AdviceFragment,
    pub semicolon: AdviceFragment,
    pub newline: AdviceFragment,
    pub single_quote: AdviceFragment,
    pub open_paren: AdviceFragment,
    pub space_open_paren: AdviceFragment,
    pub close_paren: AdviceFragment,
    pub asc: Option<AdviceFragment>,
    pub desc: AdviceFragment,
    pub include_open: Option<AdviceFragment>,
    pub validate_constraint: Option<(AdviceFragment, AdviceFragment)>,
    pub rollback_prepared: Option<AdviceFragment>,
    pub end_session_note: Option<AdviceFragment>,
    pub deadlock_write_lock_hint: Option<AdviceFragment>,
    pub deadlock_rcsi: Option<(AdviceFragment, AdviceFragment)>,
    pub ddl: Option<&'static TableDdlSyntax>,
}

/// Static product-authored SQL text (keywords, punctuation, chosen static constants, guidance comments).
///
/// Holds only an interned `&'static str` from an engine's closed [`AdviceFragmentSet`].
/// Has no `Display`, `Deref`, `From<String>`, `From<&str>`, or constructor from a string.
/// On deserialization, accepts a text string only when an engine [`AdviceFragmentSet`] is active
/// on the read stack and the string is byte-equal to a registered fragment of that engine,
/// interning it back to the static fragment. Anything else is a typed refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, TS, crate::EngineOwners)]
#[ts(type = "string")]
#[engine_owners(api = crate, generic_id)]
pub struct AdviceProductText(#[engine_owners(ignore = "interned static engine advice fragment")] &'static str);

impl AdviceProductText {
    pub const fn from_fragment(fragment: AdviceFragment) -> Self {
        Self(fragment.text)
    }

    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

impl Serialize for AdviceProductText {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}

impl<'de> Deserialize<'de> for AdviceProductText {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct FragmentVisitor;

        impl serde::de::Visitor<'_> for FragmentVisitor {
            type Value = AdviceProductText;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a registered engine advice SQL fragment")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                intern_for_active_read(value)
                    .map(AdviceProductText::from_fragment)
                    .ok_or_else(|| E::custom("unregistered or unscoped advice product fragment"))
            }
        }

        deserializer.deserialize_str(FragmentVisitor)
    }
}

/// Closed unit vocabulary for product-computed sizes (`4GB`, `64MB`, `256kB`, `4G`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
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
#[engine_owners(api = crate, generic_id)]
pub enum AdviceIdentifierQuote {
    /// Engine dialect identifier quoting (`Dialect::quote`).
    #[default]
    Engine,
    /// Render a generated name bare only if it is regular under the owner's grammar.
    Regular,
    /// Always-delimited grammar identifier quoting (`GrammarProfile::quote_strict`).
    Strict,
    /// Engine event-session identifier quoting (`Dialect::quote_event_session`).
    EventSession,
    /// Validated ASCII decimal integer (e.g. a numeric session PID).
    UnquotedDigits,
    /// Engine single-quoted string literal carrying an identifier (e.g. a query or node id).
    StringLiteral,
    /// Unicode-prefixed string literal (`N'...'`) carrying an identifier (e.g. an event-session database filter).
    UnicodeStringLiteral,
}

/// How a user-derived literal value is quoted at the granted disclosure level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate, generic_id)]
pub enum AdviceLiteralStyle {
    /// Engine setting literal (`GrammarProfile::setting_literal`).
    #[default]
    Setting,
    /// Per-database setting in a quoted SQL literal, outside the server configuration file.
    DatabaseSetting,
    /// A pragma accepts bare flags and sizes. Other text must be escaped as a literal.
    Pragma,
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
#[engine_owners(api = crate, generic_id)]
pub enum AdvicePart {
    /// Static product-authored SQL text (keywords, syntax, guidance comments, static constants).
    Product { text: AdviceProductText },
    /// Product-computed integer recommendation (rendered identically at granted and redacted levels).
    ProductNumber { value: i64 },
    /// Product-computed size recommendation with a closed unit (rendered identically at both levels).
    ProductSize { value: u64, unit: AdviceSizeUnit },
    /// The name or the ID of an object, a database, a login, a session, a server or a query. The quoter of the engine
    /// writes it, and every output shows it.
    Identifier {
        name: String,
        #[serde(default)]
        quote: AdviceIdentifierQuote,
    },
    /// User- or catalog-derived SQL expression (e.g. partial index filter, column default).
    /// Rendered verbatim at granted level and via the S9 expression redactor at redacted level.
    UserExpression { text: String },
    /// The type of a column as the catalog writes it, with its length or the values of an `enum`. It is part of the
    /// schema, so every output shows it.
    ColumnType { text: String },
    /// A name, an ID or a setting that stands in the SQL as text, such as the name of a replication slot. Every output
    /// shows it. A value from a query or a table goes into [`AdvicePart::UserExpression`].
    ShownValue {
        value: String,
        #[serde(default)]
        style: AdviceLiteralStyle,
    },
    /// The database of a statement that recorded none. The reader fills it in.
    UnnamedDatabase,
}

impl AdvicePart {
    fn input_bytes(&self) -> Result<usize> {
        let (bytes, limit) = match self {
            Self::Product { text } => (text.as_str().len(), MAX_ADVICE_TOTAL_BYTES),
            Self::Identifier { name, .. } => (name.len(), MAX_ADVICE_IDENTIFIER_BYTES),
            Self::UserExpression { text } | Self::ColumnType { text } => (text.len(), MAX_ADVICE_EXPRESSION_BYTES),
            Self::ShownValue { value, .. } => (value.len(), MAX_ADVICE_VALUE_BYTES),
            Self::ProductNumber { .. } | Self::ProductSize { .. } | Self::UnnamedDatabase => return Ok(0),
        };
        (bytes <= limit).then_some(bytes).ok_or_else(crate::invalid_source)
    }

    pub const fn fragment(fragment: AdviceFragment) -> Self {
        Self::Product { text: AdviceProductText::from_fragment(fragment) }
    }

    pub const fn product_number(value: i64) -> Self {
        Self::ProductNumber { value }
    }

    pub const fn product_size(value: u64, unit: AdviceSizeUnit) -> Self {
        Self::ProductSize { value, unit }
    }

    pub fn identifier(name: impl Into<String>, quote: AdviceIdentifierQuote) -> Self {
        Self::Identifier { name: name.into(), quote }
    }

    pub fn user_expression(text: impl Into<String>) -> Self {
        Self::UserExpression { text: text.into() }
    }

    pub fn shown_value(value: impl Into<String>, style: AdviceLiteralStyle) -> Self {
        Self::ShownValue { value: value.into(), style }
    }
}

/// Explicit disclosure level required whenever product advice SQL is rendered or redacted.
///
/// There is no default: callers must pass an explicit [`AdviceDisclosure`] level (or call the
/// single-owner methods directly on [`SqlDisclosure`]).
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
    pub engine: Option<&'static EngineId>,
    /// Static vocabulary supplied by an admitted owner, absent for unscoped SQL formatting.
    pub plan: Option<&'static crate::PlanProfile>,
    pub disclosure: AdviceDisclosure,
    pub dialect: &'static dyn Dialect,
    pub grammar: &'static GrammarProfile,
}

impl AdvicePresentation {
    pub fn present_advice(self, sql: &AdviceSql) -> Result<String> {
        present_advice(sql, self.disclosure, self.dialect, self.grammar)
    }

    pub fn present_suggested(self, sql: &SuggestedSql) -> Result<String> {
        present_suggested(sql, self.disclosure, self.dialect, self.grammar)
    }

    pub fn new(disclosure: AdviceDisclosure, dialect: &'static dyn Dialect, grammar: &'static GrammarProfile) -> Self {
        Self { engine: None, plan: None, disclosure, dialect, grammar }
    }

    pub fn for_owner(disclosure: AdviceDisclosure, owner: impl crate::disclosure::SqlOwner) -> Self {
        Self {
            engine: Some(owner.owner_id()),
            plan: Some(owner.sql_plan_profile()),
            disclosure,
            dialect: owner.sql_dialect(),
            grammar: owner.sql_grammar(),
        }
    }

    pub fn granted_for(owner: impl crate::disclosure::SqlOwner) -> Self {
        Self::for_owner(AdviceDisclosure::Granted, owner)
    }

    pub fn redacted_for(owner: impl crate::disclosure::SqlOwner) -> Self {
        Self::for_owner(AdviceDisclosure::Redacted, owner)
    }

    pub fn granted(dialect: &'static dyn Dialect, grammar: &'static GrammarProfile) -> Self {
        Self::new(AdviceDisclosure::Granted, dialect, grammar)
    }

    pub fn redacted(dialect: &'static dyn Dialect, grammar: &'static GrammarProfile) -> Self {
        Self::new(AdviceDisclosure::Redacted, dialect, grammar)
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

/// Catalog keys may have an ordering suffix. A decoded plan name such as "rank DESC"
/// is a single identifier, irrespective of how its last word is spelled.
#[derive(Clone, Copy)]
pub enum AdviceIndexKeys<'a> {
    Catalog(&'a [String]),
    Columns(&'a [String]),
}

impl<'a> AdviceIndexKeys<'a> {
    fn iter(self) -> impl Iterator<Item = (&'a str, bool)> {
        let (keys, catalog) = match self {
            Self::Catalog(keys) => (keys, true),
            Self::Columns(keys) => (keys, false),
        };
        keys.iter().map(move |key| if catalog { strip_asc_desc(key) } else { (key.as_str(), false) })
    }
}

/// Structured index specification for product-generated `CREATE INDEX` advice SQL.
pub struct NewIndexSpec<'a> {
    pub target: AdviceRelation<'a>,
    pub unique: bool,
    pub name: &'a str,
    pub keys: AdviceIndexKeys<'a>,
    pub include: &'a [String],
    pub filter: Option<&'a str>,
    pub online: Online,
    /// The partitions of the table that are known, each before its own. An engine whose server builds the parts by
    /// itself, and lets others write meanwhile, has no use for them.
    pub parts: &'a [crate::NewIndexPart<'a>],
}

/// Typed setting value for product-generated configuration SQL.
///
/// Product-chosen constants, numbers, and sizes stay visible at the redacted disclosure level;
/// so do the values that the scan found, because a setting is no customer data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingValue<'a> {
    /// Engine-declared static product setting fragment (`ON`, `off`, `WAL`, `16MB`, `5000ms`).
    Static(AdviceFragment),
    /// Product-computed integer recommendation (`1`, `50`, `4096`).
    ProductNumber(i64),
    /// Product-computed size recommendation with a closed unit (`4GB`, `64MB`, `256kB`).
    ProductSize(u64, AdviceSizeUnit),
    /// A value that the scan found or a caller proposes, quoted by the engine.
    UserDerived(Cow<'a, str>),
}

impl<'a> SettingValue<'a> {
    pub const fn static_fragment(value: AdviceFragment) -> Self {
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

    /// The value in a sentence, not in SQL. A recorded sentence knows that it's a setting's.
    pub fn display_text(&self) -> Cow<'a, str> {
        let text = match self {
            Self::Static(s) => Cow::Borrowed(s.as_str()),
            Self::ProductNumber(n) => return Cow::Owned(crate::format::digits(n.to_string())),
            Self::ProductSize(v, u) => Cow::Owned(format!("{v}{}", u.suffix())),
            Self::UserDerived(s) => s.clone(),
        };
        let recorded = crate::i18n::token(|| crate::i18n::MessageValue::Word(crate::i18n::MessageWord::setting(&text)));
        recorded.map_or(text, Cow::Owned)
    }

    /// Whether a value from outside holds one of `letters`.
    pub fn holds(&self, letters: &[char]) -> bool {
        matches!(self, Self::UserDerived(text) if text.contains(letters))
    }
}

enum AdviceReadPin {
    /// A multi-owner container (or explicit roster read) that admits any engine in `by_engine`.
    RosterMultiOwner,
    /// A single-engine container (`Report`, `Snapshot`, or explicit `with_engine_advice_fragments`)
    /// whose pinned engine MUST match any nested `advice_engine` before consulting `by_engine`.
    SingleEngine(Option<String>),
    /// An anonymous fragment scope without an owning engine identifier.
    AnonymousFragments,
}

struct AdviceReadFrame {
    current: Option<AdviceFragmentSet>,
    pin: AdviceReadPin,
    by_engine: Option<Vec<(EngineId, AdviceFragmentSet)>>,
}

thread_local! {
    static ADVICE_READ_STACK: RefCell<Vec<AdviceReadFrame>> = const { RefCell::new(Vec::new()) };
}

struct AdviceReadGuard;

impl Drop for AdviceReadGuard {
    fn drop(&mut self) {
        ADVICE_READ_STACK.with(|stack| {
            stack.borrow_mut().pop();
        });
    }
}

fn intern_for_active_read(candidate: &str) -> Option<AdviceFragment> {
    ADVICE_READ_STACK.with(|stack| {
        let borrow = stack.borrow();
        let top = borrow.last()?;
        top.current?.intern(candidate)
    })
}

/// A stored row may be read on its own or under a collection's admitted owner. Only a
/// standalone read can consult the registered profile for its declared engine. Enclosing
/// single-engine and roster scopes are authoritative, including when either refuses the tag.
pub fn resolve_stored_advice_fragments(
    owner: &EngineId,
    registered: impl FnOnce(&str) -> Option<AdviceFragmentSet>,
) -> Result<AdviceFragmentSet> {
    let standalone = ADVICE_READ_STACK.with(|stack| stack.borrow().is_empty());
    let fragments = if standalone {
        registered(owner.as_str())
    } else {
        resolve_scoped_advice_fragments(owner, true).map_err(|_| crate::invalid_source())?
    };
    fragments.ok_or_else(crate::invalid_source)
}

/// Resolve the fragment registry for a nested record in its enclosing read scope.
///
/// - When a single-engine container pins an engine (`Report`, `Snapshot`, or
///   `with_engine_advice_fragments`), `owner` MUST match that pinned engine FIRST, regardless of
///   any enclosing roster map; if a roster map is also active, `owner` must additionally be
///   admitted by that roster.
/// - When a multi-owner roster scope is active (`with_roster_advice_fragments`), `owner` MUST be
///   admitted by that roster (even if the record has no advice SQL) and its own fragment
///   registry is returned.
/// - When no engine or roster scope is active, returns `Err` if `has_advice_sql` is true.
pub(crate) fn resolve_scoped_advice_fragments(
    owner: &EngineId,
    has_advice_sql: bool,
) -> std::result::Result<Option<AdviceFragmentSet>, &'static str> {
    ADVICE_READ_STACK.with(|stack| {
        let borrow = stack.borrow();
        let Some(top) = borrow.last() else {
            return if has_advice_sql {
                Err("deadlock advice sql requires an admitted engine fragment scope")
            } else {
                Ok(None)
            };
        };
        match &top.pin {
            AdviceReadPin::SingleEngine(None) => Err("deadlock advice_engine requires a valid enclosing engine"),
            AdviceReadPin::SingleEngine(Some(pinned)) => {
                if pinned.as_str() != owner.as_str() {
                    return Err("deadlock advice_engine does not match the enclosing engine");
                }
                if let Some(map) = &top.by_engine {
                    match map.iter().find(|(id, _)| id == owner) {
                        Some((_, set)) => Ok(Some(*set)),
                        None => Err("deadlock advice_engine is not admitted by the active roster"),
                    }
                } else {
                    match top.current {
                        Some(set) => Ok(Some(set)),
                        None if has_advice_sql => Err("deadlock advice_engine has no registered advice fragments"),
                        None => Ok(None),
                    }
                }
            }
            AdviceReadPin::RosterMultiOwner => match &top.by_engine {
                Some(map) => match map.iter().find(|(id, _)| id == owner) {
                    Some((_, set)) => Ok(Some(*set)),
                    None => Err("deadlock advice_engine is not admitted by the active roster"),
                },
                None if has_advice_sql => Err("deadlock advice sql requires an admitted engine or roster read scope"),
                None => Ok(None),
            },
            AdviceReadPin::AnonymousFragments => {
                if has_advice_sql {
                    Err("deadlock advice sql requires an admitted engine or roster read scope")
                } else {
                    Ok(None)
                }
            }
        }
    })
}

/// Resolve the active [`AdviceFragmentSet`] for an engine tag during deserialization.
///
/// When an explicit roster read scope is installed on the stack, resolves strictly within that
/// roster; otherwise delegates to `fallback` (such as the host's built-in roster).
pub fn resolve_read_advice_fragments(
    engine_tag: &str,
    fallback: impl FnOnce(&str) -> Option<AdviceFragmentSet>,
) -> Option<AdviceFragmentSet> {
    let explicit = ADVICE_READ_STACK.with(|stack| {
        let borrow = stack.borrow();
        let top = borrow.last()?;
        let map = top.by_engine.as_ref()?;
        Some(map.iter().find(|(id, _)| id.as_str() == engine_tag).map(|(_, set)| *set))
    });
    match explicit {
        Some(found) => found,
        None => fallback(engine_tag),
    }
}

fn push_advice_read_frame<R>(
    current: Option<AdviceFragmentSet>,
    pin: AdviceReadPin,
    by_engine: Option<Vec<(EngineId, AdviceFragmentSet)>>,
    f: impl FnOnce() -> R,
) -> R {
    ADVICE_READ_STACK.with(|stack| {
        stack.borrow_mut().push(AdviceReadFrame { current, pin, by_engine });
    });
    let _guard = AdviceReadGuard;
    f()
}

/// Deserialize advice SQL within a single engine's closed [`AdviceFragmentSet`].
pub fn with_advice_fragments<R>(fragments: AdviceFragmentSet, f: impl FnOnce() -> R) -> R {
    with_optional_advice_fragments(Some(fragments), f)
}

/// Deserialize advice SQL with an optional engine fragment set (`None` refuses every product part).
/// Preserves any enclosing roster map for nested lookups.
pub fn with_optional_advice_fragments<R>(fragments: Option<AdviceFragmentSet>, f: impl FnOnce() -> R) -> R {
    let inherited_map = ADVICE_READ_STACK.with(|stack| stack.borrow().last().and_then(|frame| frame.by_engine.clone()));
    push_advice_read_frame(fragments, AdviceReadPin::AnonymousFragments, inherited_map, f)
}

/// Deserialize advice SQL for an optional single-engine container tag and its fragment set.
/// Pins the container engine so a foreign deadlock `advice_engine` is refused even inside a roster
/// scope, while preserving any enclosing roster map for roster admission checks.
pub fn with_optional_engine_advice_fragments<R>(
    engine_tag: Option<&str>,
    fragments: Option<AdviceFragmentSet>,
    f: impl FnOnce() -> R,
) -> R {
    let inherited_map = ADVICE_READ_STACK.with(|stack| stack.borrow().last().and_then(|frame| frame.by_engine.clone()));
    push_advice_read_frame(fragments, AdviceReadPin::SingleEngine(engine_tag.map(str::to_owned)), inherited_map, f)
}

/// Deserialize advice SQL for one admitted [`crate::Engine`].
pub fn with_engine_advice_fragments<R>(engine: crate::Engine, f: impl FnOnce() -> R) -> R {
    with_optional_engine_advice_fragments(Some(engine.spec().id.as_str()), Some(engine.dialect().advice_fragments()), f)
}

/// Deserialize advice SQL using an explicit [`crate::Roster`] (and optional default engine).
///
/// While active, multi-owner container deserializers resolve each admitted engine's fragment set
/// strictly from `roster`; single-engine containers inside this scope still pin their own engine.
pub fn with_roster_advice_fragments<R>(
    roster: &crate::Roster,
    default_engine: Option<crate::Engine>,
    f: impl FnOnce() -> R,
) -> R {
    let map: Vec<(EngineId, AdviceFragmentSet)> =
        roster.engines().map(|engine| (engine.id(), engine.dialect().advice_fragments())).collect();
    let current = default_engine.map(|engine| engine.dialect().advice_fragments());
    push_advice_read_frame(current, AdviceReadPin::RosterMultiOwner, Some(map), f)
}

mod read;
pub(crate) use read::DeferredAdviceSql;

/// Front-door JSON payload already serialized through the ONE advice presentation function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct PresentedJson(pub serde_json::Value);

struct PresentationFrame {
    disclosure: AdviceDisclosure,
    /// False if nobody said who reads, and [`for_any_reader`] took the least that a reader may see.
    is_stated: bool,
    current: Option<AdvicePresentation>,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
    /// What this answer withheld and has to tell apart. A part of the answer goes on with the numbers of the whole.
    withheld: Rc<RefCell<BTreeMap<String, usize>>>,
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
        stack.borrow().last().filter(|frame| frame.is_stated).map(|frame| match frame.current {
            Some(target) => ActivePresentation::Target(target),
            None => ActivePresentation::Unscoped,
        })
    })
}

/// Read the active front-door presentation disclosure level, if any.
pub fn active_presentation_disclosure() -> Option<AdviceDisclosure> {
    PRESENTATION_STACK.with(|stack| stack.borrow().last().map(|frame| frame.disclosure))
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
    with_optional_presentation_map(default.disclosure, Some(default), by_engine, f)
}

fn with_optional_presentation_map<R>(
    disclosure: AdviceDisclosure,
    default: Option<AdvicePresentation>,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
    f: impl FnOnce() -> R,
) -> R {
    PRESENTATION_STACK.with(|stack| {
        let mut stack = stack.borrow_mut();
        let withheld = stack.last().map(|frame| frame.withheld.clone()).unwrap_or_default();
        stack.push(PresentationFrame { disclosure, is_stated: true, current: default, by_engine, withheld });
    });
    let _guard = PresentationGuard;
    f()
}

/// Runs `f` for a reader whose rights are known, without any SQL to write.
#[cfg(test)]
pub(crate) fn with_disclosure<R>(disclosure: AdviceDisclosure, f: impl FnOnce() -> R) -> R {
    with_optional_presentation_map(disclosure, None, Vec::new(), f)
}

/// Runs `f`, which writes an answer that somebody reads. If no caller said who that is, it's written for somebody without
/// the originals. Every surface writes its answers through here, so a forgotten scope shows too little and never too much.
pub fn for_any_reader<R>(f: impl FnOnce() -> R) -> R {
    if active_presentation_disclosure().is_some() {
        return f();
    }
    PRESENTATION_STACK.with(|stack| {
        stack.borrow_mut().push(PresentationFrame {
            disclosure: AdviceDisclosure::Redacted,
            is_stated: false,
            current: None,
            by_engine: Vec::new(),
            withheld: Rc::default(),
        });
    });
    let _guard = PresentationGuard;
    f()
}

/// Which of the different originals this one is that the answer withholds, beginning with 1. `None` if nobody reads, or if
/// the reader may see it. The number says that two are the same or not, and nothing about either of them.
pub(crate) fn withheld_number(original: &str) -> Option<usize> {
    PRESENTATION_STACK.with(|stack| {
        let stack = stack.borrow();
        let frame = stack.last().filter(|frame| frame.disclosure == AdviceDisclosure::Redacted)?;
        let mut withheld = frame.withheld.borrow_mut();
        if let Some(&known) = withheld.get(original) {
            return Some(known);
        }
        let next = withheld.len() + 1;
        withheld.insert(original.to_owned(), next);
        Some(next)
    })
}

/// Runs `f`, which writes a record for a store or takes its digest. The record gets whole, even while an answer is being
/// written for a reader: what a reader sees must never become what is stored.
pub fn for_the_store<R>(f: impl FnOnce() -> R) -> R {
    struct Readers(Vec<PresentationFrame>);
    impl Drop for Readers {
        fn drop(&mut self) {
            PRESENTATION_STACK.set(std::mem::take(&mut self.0));
        }
    }
    let _readers = Readers(PRESENTATION_STACK.take());
    f()
}

/// Temporarily switch the active presentation target to `engine` when front-door presentation is
/// active. If `engine` neither appears in the enclosing `by_engine` map nor matches the active
/// frame's declared engine, pushes [`ActivePresentation::Unscoped`] so nested advice fails closed
/// instead of inheriting the enclosing engine's dialect and grammar.
pub fn with_engine_presentation<R>(engine: &EngineId, f: impl FnOnce() -> R) -> R {
    let next_frame = PRESENTATION_STACK.with(|stack| {
        let borrow = stack.borrow();
        let top = borrow.last().filter(|frame| frame.is_stated)?;
        if let Some((_, target)) = top.by_engine.iter().find(|(id, _)| id == engine) {
            return Some((top.disclosure, Some(*target), top.by_engine.clone()));
        }
        if top.current.and_then(|target| target.engine).is_some_and(|current| current == engine) {
            return Some((top.disclosure, top.current, top.by_engine.clone()));
        }
        Some((top.disclosure, None, top.by_engine.clone()))
    });
    match next_frame {
        Some((disclosure, target, map)) => with_optional_presentation_map(disclosure, target, map, f),
        None => f(),
    }
}

/// The ONE presentation function for product-generated [`AdviceSql`].
pub fn present_advice(
    sql: &AdviceSql,
    disclosure: AdviceDisclosure,
    dialect: &dyn Dialect,
    grammar: &GrammarProfile,
) -> Result<String> {
    sql.render(disclosure, dialect, grammar)
}

/// The ONE presentation function for [`SuggestedSql`] (product advice or user/engine statement).
pub fn present_suggested(
    sql: &SuggestedSql,
    disclosure: AdviceDisclosure,
    dialect: &dyn Dialect,
    grammar: &GrammarProfile,
) -> Result<String> {
    sql.render(disclosure, dialect, grammar)
}

/// Serialize a front-door JSON value through the ONE advice presentation function.
pub fn present_json_value<T: Serialize + ?Sized>(value: &T, target: AdvicePresentation) -> Result<serde_json::Value> {
    present_json_value_with_map(value, target, Vec::new())
}

/// Serialize a front-door JSON value with per-engine presentation targets.
pub fn present_json_value_with_map<T: Serialize + ?Sized>(
    value: &T,
    default: AdvicePresentation,
    by_engine: Vec<(EngineId, AdvicePresentation)>,
) -> Result<serde_json::Value> {
    with_presentation_map(default, by_engine, || serde_json::to_value(value).map_err(|_| crate::invalid_source()))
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
    with_presentation_map(default, by_engine, || serde_json::to_string(value).map_err(|_| crate::invalid_source()))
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
    disclosure: AdviceDisclosure,
) -> Vec<(EngineId, AdvicePresentation)> {
    roster.engines().map(|engine| (engine.id(), AdvicePresentation::for_owner(disclosure, engine))).collect()
}

/// Run a bounded or streaming front-door serializer without guessing a default owner.
/// Nested engine-tagged values select their admitted dialect through `with_engine_presentation`.
pub fn with_roster_presentation<R>(roster: &crate::Roster, disclosure: AdviceDisclosure, f: impl FnOnce() -> R) -> R {
    with_optional_presentation_map(disclosure, None, presentation_map_for_roster(roster, disclosure), f)
}

/// Serialize a front-door JSON value using `default_engine` as the default dialect/grammar and
/// `roster` to resolve any nested plans or records from other admitted engines.
pub fn present_json_for_engine<T: Serialize + ?Sized>(
    value: &T,
    default_engine: crate::Engine,
    roster: &crate::Roster,
    disclosure: AdviceDisclosure,
) -> Result<serde_json::Value> {
    let default = AdvicePresentation::for_owner(disclosure, default_engine);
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
    disclosure: AdviceDisclosure,
) -> Result<serde_json::Value> {
    roster.admit_value(value)?;
    let claims = crate::OwnerVisitor::collect(value).map_err(|_| crate::invalid_source())?;
    let default = match claims.owners() {
        [only] => {
            let engine = roster.require(only)?;
            Some(AdvicePresentation::for_owner(disclosure, engine))
        }
        _ => None,
    };
    let by_engine = presentation_map_for_roster(roster, disclosure);
    with_optional_presentation_map(disclosure, default, by_engine, || {
        serde_json::to_value(value).map_err(|_| crate::invalid_source())
    })
}

/// Ordered typed parts forming product-authored advice SQL.
///
/// Never constructible from a dynamic `String` or `&str`, never implements `Display` or `Deref`,
/// and serializes as a typed JSON object (`{"parts": [...]}`) in saved/wire form. Inside a
/// front-door [`with_presentation`] scope it serializes as rendered SQL text via [`present_advice`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, TS, crate::EngineOwners)]
#[serde(try_from = "DeferredAdviceSql")]
#[engine_owners(api = crate, generic_id)]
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

    pub fn from_fragment(fragment: AdviceFragment) -> Self {
        let mut builder = Self::builder();
        builder.fragment(fragment);
        builder.build()
    }

    pub fn from_parts(parts: Vec<AdvicePart>) -> Self {
        Self { parts }
    }

    /// Canary-free invalid placeholder used by infallible in-place redaction when an advice value
    /// fails validation so subsequent presentation still fails closed without leaking original text.
    pub(crate) fn fail_closed_invalid() -> Self {
        Self { parts: vec![AdvicePart::identifier(String::new(), AdviceIdentifierQuote::Engine)] }
    }

    /// Join non-empty advice blocks with an engine-registered static separator fragment.
    pub fn join(items: impl IntoIterator<Item = Self>, separator: AdviceFragment) -> Option<Self> {
        Self::join_with(items, &[separator])
    }

    /// Keep a blank line between independent batches while retaining typed fragments.
    pub fn join_batches(items: impl IntoIterator<Item = Self>, syntax: &AdviceSyntax) -> Option<Self> {
        Self::join_with(items, &[syntax.newline, syntax.newline])
    }

    fn join_with(items: impl IntoIterator<Item = Self>, separators: &[AdviceFragment]) -> Option<Self> {
        let mut parts = Vec::new();
        let mut first = true;
        for item in items {
            if item.parts.is_empty() {
                continue;
            }
            if !first {
                parts.extend(separators.iter().copied().filter(|s| !s.is_empty()).map(AdvicePart::fragment));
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

    fn check_budget(&self) -> Result<()> {
        if self.parts.len() > MAX_ADVICE_PARTS {
            return Err(crate::invalid_source());
        }
        let mut remaining = MAX_ADVICE_TOTAL_BYTES;
        for part in &self.parts {
            remaining = remaining.checked_sub(part.input_bytes()?).ok_or_else(crate::invalid_source)?;
        }
        Ok(())
    }

    /// Render the advice SQL under `policy` using the engine's quoter and grammar.
    ///
    /// Every product fragment is verified against `dialect.advice_fragments()`, and any identifier
    /// or literal refused by the quoter turns the entire advice into a typed refusal, never partial SQL.
    pub fn render(
        &self,
        disclosure: AdviceDisclosure,
        dialect: &dyn Dialect,
        grammar: &GrammarProfile,
    ) -> Result<String> {
        self.check_budget()?;
        let fragments = dialect.advice_fragments();
        let mut out = String::new();
        for part in &self.parts {
            match part {
                AdvicePart::Product { text } => {
                    if !fragments.contains_str(text.as_str()) {
                        return Err(crate::invalid_source());
                    }
                    out.push_str(text.as_str());
                }
                AdvicePart::ProductNumber { value } => {
                    use std::fmt::Write;
                    let _ = write!(out, "{value}");
                }
                AdvicePart::ProductSize { value, unit } => {
                    use std::fmt::Write;
                    let _ = write!(out, "{value}{}", unit.suffix());
                }
                AdvicePart::Identifier { name, quote } => {
                    out.push_str(&render_identifier(name, *quote, dialect, grammar)?);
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
                AdvicePart::ColumnType { text } => {
                    if text.len() > MAX_ADVICE_EXPRESSION_BYTES || text.contains('\0') {
                        return Err(crate::invalid_source());
                    }
                    out.push_str(text);
                }
                AdvicePart::ShownValue { value, style } => {
                    if value.len() > MAX_ADVICE_VALUE_BYTES {
                        return Err(crate::invalid_source());
                    }
                    let shown = if disclosure.allows_original() { value.into() } else { crate::without_secrets(value) };
                    out.push_str(&render_literal(&shown, *style, grammar)?);
                }
                AdvicePart::UnnamedDatabase => out.push_str("[database]"),
            }
        }
        Ok(out)
    }

    /// This statement as an argument of a sentence, without the values that a shared copy hides. What is left are our words
    /// and names, so a shared copy shows them whole, under any argument.
    pub fn in_a_sentence(&self, dialect: &dyn Dialect, grammar: &GrammarProfile) -> Result<MessageValue> {
        let shown = self.render(AdviceDisclosure::Redacted, dialect, grammar)?;
        Ok(MessageValue::Word(MessageWord::setting(&shown)))
    }

    /// Take the values out of user expressions and the passwords out of shown values, so a shared record holds neither.
    /// A malformed identifier or an unregistered product fragment is refused.
    pub fn redact(
        &self,
        disclosure: AdviceDisclosure,
        dialect: &dyn Dialect,
        grammar: &GrammarProfile,
    ) -> Result<Self> {
        self.check_budget()?;
        let fragments = dialect.advice_fragments();
        if disclosure.allows_original() {
            for part in &self.parts {
                if let AdvicePart::Product { text } = part
                    && !fragments.contains_str(text.as_str())
                {
                    return Err(crate::invalid_source());
                }
            }
            return Ok(self.clone());
        }
        let mut parts = Vec::with_capacity(self.parts.len());
        for part in &self.parts {
            match part {
                AdvicePart::Product { text } => {
                    if !fragments.contains_str(text.as_str()) {
                        return Err(crate::invalid_source());
                    }
                    parts.push(part.clone());
                }
                AdvicePart::ProductNumber { .. } | AdvicePart::ProductSize { .. } | AdvicePart::UnnamedDatabase => {
                    parts.push(part.clone());
                }
                AdvicePart::Identifier { name, quote } => {
                    render_identifier(name, *quote, dialect, grammar)?;
                    parts.push(part.clone());
                }
                AdvicePart::UserExpression { text } => {
                    if text.len() > MAX_ADVICE_EXPRESSION_BYTES || text.contains('\0') {
                        return Err(crate::invalid_source());
                    }
                    parts.push(AdvicePart::user_expression(crate::sql::redact_expression_for_grammar(text, grammar)));
                }
                AdvicePart::ColumnType { text } => {
                    if text.len() > MAX_ADVICE_EXPRESSION_BYTES || text.contains('\0') {
                        return Err(crate::invalid_source());
                    }
                    parts.push(part.clone());
                }
                AdvicePart::ShownValue { value, style } => {
                    if value.len() > MAX_ADVICE_VALUE_BYTES {
                        return Err(crate::invalid_source());
                    }
                    parts.push(AdvicePart::shown_value(crate::without_secrets(value), *style));
                }
            }
        }
        Ok(Self { parts })
    }
}

/// Incremental builder for [`AdviceSql`]. Every method accepts only typed parts and engine-declared
/// [`AdviceFragment`] constants.
#[derive(Clone, Debug, Default)]
pub struct AdviceSqlBuilder {
    parts: Vec<AdvicePart>,
}

impl AdviceSqlBuilder {
    pub fn fragment(&mut self, fragment: AdviceFragment) -> &mut Self {
        if !fragment.is_empty() {
            self.parts.push(AdvicePart::fragment(fragment));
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

    pub fn identifier(&mut self, name: impl Into<String>, quote: AdviceIdentifierQuote) -> &mut Self {
        self.parts.push(AdvicePart::identifier(name, quote));
        self
    }

    /// Push a dot-qualified schema-object reference (e.g. `schema.table`), allowing only a single absent
    /// leading optional qualifier (`&["", "table"]`) and preserving any other empty component for refusal.
    pub fn qualified_object(
        &mut self,
        components: &[&str],
        syntax: &AdviceSyntax,
        quote: AdviceIdentifierQuote,
    ) -> &mut Self {
        let effective = if components.len() == 2 && components[0].is_empty() { &components[1..] } else { components };
        if effective.is_empty() {
            self.parts.push(AdvicePart::identifier(String::new(), quote));
            return self;
        }
        for (idx, &component) in effective.iter().enumerate() {
            if idx > 0 {
                self.fragment(syntax.dot);
            }
            self.parts.push(AdvicePart::identifier(component, quote));
        }
        self
    }

    pub fn expression(&mut self, text: impl Into<String>) -> &mut Self {
        self.parts.push(AdvicePart::user_expression(text));
        self
    }

    pub fn column_type(&mut self, text: impl Into<String>) -> &mut Self {
        self.parts.push(AdvicePart::ColumnType { text: text.into() });
        self
    }

    /// Push a name, an ID or a setting as text. Every output shows it: see [`AdvicePart::ShownValue`].
    pub fn shown_value(&mut self, value: impl Into<String>, style: AdviceLiteralStyle) -> &mut Self {
        self.parts.push(AdvicePart::shown_value(value, style));
        self
    }

    /// Push a structured [`AdviceRelation`].
    pub fn relation(
        &mut self,
        relation: AdviceRelation<'_>,
        syntax: &AdviceSyntax,
        quote: AdviceIdentifierQuote,
    ) -> &mut Self {
        match relation {
            AdviceRelation::Table(table) => self.identifier(table, quote),
            AdviceRelation::Qualified { schema, table } => self.qualified_object(&[schema, table], syntax, quote),
            AdviceRelation::Parts(parts) => self.qualified_object(parts, syntax, quote),
        }
    }

    /// Push index key columns (handling trailing `DESC`, and explicit `ASC` when `force_order` is set).
    pub fn index_keys(
        &mut self,
        keys: AdviceIndexKeys<'_>,
        force_order: bool,
        syntax: &AdviceSyntax,
        quote: AdviceIdentifierQuote,
    ) -> &mut Self {
        for (idx, (name, descending)) in keys.iter().enumerate() {
            if idx > 0 {
                self.fragment(syntax.comma_space);
            }
            self.identifier(name, quote);
            if descending {
                self.fragment(syntax.desc);
            } else if force_order && let Some(asc) = syntax.asc {
                self.fragment(asc);
            }
        }
        self
    }

    /// Push `INCLUDE (...)` clause for columns not already present in `keys`.
    pub fn index_include(
        &mut self,
        keys: AdviceIndexKeys<'_>,
        include: &[String],
        syntax: &AdviceSyntax,
        quote: AdviceIdentifierQuote,
    ) -> &mut Self {
        let Some(include_open) = syntax.include_open else {
            return self;
        };
        let mut count = 0usize;
        for col in include {
            if keys.iter().any(|(name, _)| name.eq_ignore_ascii_case(col)) {
                continue;
            }
            if count == 0 {
                self.fragment(include_open);
            } else {
                self.fragment(syntax.comma_space);
            }
            self.identifier(col, quote);
            count += 1;
        }
        if count > 0 {
            self.fragment(syntax.close_paren);
        }
        self
    }

    /// Push a typed [`SettingValue`] formatted with standard engine setting literal rules
    /// (unsigned decimals unquoted, everything else quoted).
    pub fn setting_value_literal(&mut self, value: &SettingValue<'_>, syntax: &AdviceSyntax) -> &mut Self {
        match value {
            SettingValue::Static(s) => {
                if is_unsigned_decimal_text(s.as_str()) {
                    self.fragment(*s);
                } else {
                    self.fragment(syntax.single_quote).fragment(*s).fragment(syntax.single_quote);
                }
            }
            SettingValue::ProductNumber(n) => {
                self.number(*n);
            }
            SettingValue::ProductSize(v, u) => {
                self.fragment(syntax.single_quote).size(*v, *u).fragment(syntax.single_quote);
            }
            SettingValue::UserDerived(s) => {
                self.shown_value(s.as_ref(), AdviceLiteralStyle::Setting);
            }
        }
        self
    }

    /// Push a typed [`SettingValue`] always wrapped in single quotes (Yugabyte `ALTER DATABASE ... SET`).
    pub fn setting_value_quoted(&mut self, value: &SettingValue<'_>, syntax: &AdviceSyntax) -> &mut Self {
        match value {
            SettingValue::Static(s) => {
                self.fragment(syntax.single_quote).fragment(*s).fragment(syntax.single_quote);
            }
            SettingValue::ProductNumber(n) => {
                self.fragment(syntax.single_quote).number(*n).fragment(syntax.single_quote);
            }
            SettingValue::ProductSize(v, u) => {
                self.fragment(syntax.single_quote).size(*v, *u).fragment(syntax.single_quote);
            }
            SettingValue::UserDerived(s) => {
                self.shown_value(s.as_ref(), AdviceLiteralStyle::String);
            }
        }
        self
    }

    /// Bare product flags, numbers and sizes in a configuration file or PRAGMA.
    /// The same rule never turns a caller-supplied value into product text.
    pub fn setting_value_pragma(&mut self, value: &SettingValue<'_>) -> &mut Self {
        match value {
            SettingValue::Static(s) => self.fragment(*s),
            SettingValue::ProductNumber(n) => self.number(*n),
            SettingValue::ProductSize(v, u) => self.size(*v, *u),
            SettingValue::UserDerived(s) => self.shown_value(s.as_ref(), AdviceLiteralStyle::Pragma),
        }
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
#[engine_owners(api = crate, generic_id)]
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
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields, try_from = "read::SuggestedWire")]
#[engine_owners(api = crate, generic_id)]
pub enum SuggestedSql {
    Advice(AdviceSql),
    Statement {
        text: String,
        source: StatementSqlSource,
        /// Product SQL added by refinement retains its own disclosure policy.
        #[serde(default)]
        follow_up: Option<AdviceSql>,
    },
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
            Advice {
                parts: &'a [AdvicePart],
            },
            Statement {
                text: &'a str,
                source: StatementSqlSource,
                #[serde(skip_serializing_if = "Option::is_none")]
                follow_up: Option<&'a AdviceSql>,
            },
        }
        let wire = match self {
            Self::Advice(sql) => Wire::Advice { parts: &sql.parts },
            Self::Statement { text, source, follow_up } => {
                Wire::Statement { text, source: *source, follow_up: follow_up.as_ref() }
            }
        };
        wire.serialize(serializer)
    }
}

impl From<AdviceSql> for SuggestedSql {
    fn from(sql: AdviceSql) -> Self {
        Self::Advice(sql)
    }
}

impl SuggestedSql {
    pub fn advice(sql: AdviceSql) -> Self {
        Self::Advice(sql)
    }

    pub fn from_fragment(fragment: AdviceFragment) -> Self {
        Self::Advice(AdviceSql::from_fragment(fragment))
    }

    pub fn user_statement(text: impl Into<String>) -> Self {
        Self::Statement { text: text.into(), source: StatementSqlSource::User, follow_up: None }
    }

    pub fn engine_statement(text: impl Into<String>) -> Self {
        Self::Statement { text: text.into(), source: StatementSqlSource::Engine, follow_up: None }
    }

    /// Append a product-authored step without reclassifying the original statement.
    pub fn append_advice(&mut self, step: AdviceSql, separator: AdviceFragment) {
        let target = match self {
            Self::Advice(advice) => advice,
            Self::Statement { follow_up, .. } => follow_up.get_or_insert_with(|| AdviceSql::from_parts(Vec::new())),
        };
        target.parts.push(AdvicePart::fragment(separator));
        target.parts.extend(step.parts);
    }

    pub fn as_advice(&self) -> Option<&AdviceSql> {
        match self {
            Self::Advice(sql) => Some(sql),
            Self::Statement { .. } => None,
        }
    }

    pub fn render(
        &self,
        disclosure: AdviceDisclosure,
        dialect: &dyn Dialect,
        grammar: &GrammarProfile,
    ) -> Result<String> {
        match self {
            Self::Advice(sql) => sql.render(disclosure, dialect, grammar),
            Self::Statement { text, follow_up, .. } => {
                let mut rendered = if disclosure.allows_original() {
                    text.clone()
                } else {
                    crate::sql::redact_sql_for_grammar(text, grammar)
                };
                if let Some(step) = follow_up {
                    rendered.push_str(&step.render(disclosure, dialect, grammar)?);
                }
                Ok(rendered)
            }
        }
    }

    /// Take the values and the passwords out of the statement. See [`AdviceSql::redact`].
    pub fn redact(
        &self,
        disclosure: AdviceDisclosure,
        dialect: &dyn Dialect,
        grammar: &GrammarProfile,
    ) -> Result<Self> {
        if disclosure.allows_original() {
            return Ok(self.clone());
        }
        match self {
            Self::Advice(sql) => Ok(Self::Advice(sql.redact(disclosure, dialect, grammar)?)),
            Self::Statement { text, source, follow_up } => Ok(Self::Statement {
                text: crate::sql::redact_sql_for_grammar(text, grammar),
                source: *source,
                follow_up: follow_up.as_ref().map(|step| step.redact(disclosure, dialect, grammar)).transpose()?,
            }),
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
            dialect.quote(name).map_err(|_| crate::invalid_source())
        }
        AdviceIdentifierQuote::Regular => {
            validate_advice_identifier(name)?;
            grammar.render_identifier(name).map_err(|_| crate::invalid_source())
        }
        AdviceIdentifierQuote::Strict => {
            validate_advice_identifier(name)?;
            grammar.quote_strict(name).map_err(|_| crate::invalid_source())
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

fn bare_pragma_value(value: &str) -> bool {
    if ["on", "off", "true", "false", "yes", "no"].iter().any(|flag| value.eq_ignore_ascii_case(flag)) {
        return true;
    }
    let unit = value.trim_start_matches(|c: char| c.is_ascii_digit());
    use AdviceSizeUnit::*;
    unit.len() < value.len()
        && [Bytes, Kilobytes, KilobytesUpper, Megabytes, Gigabytes, Terabytes, ShortK, ShortM, ShortG, ShortT]
            .iter()
            .any(|allowed| allowed.suffix() == unit)
}

fn render_literal(value: &str, style: AdviceLiteralStyle, grammar: &GrammarProfile) -> Result<String> {
    match style {
        AdviceLiteralStyle::Pragma if bare_pragma_value(value) => Ok(value.to_owned()),
        AdviceLiteralStyle::Setting | AdviceLiteralStyle::Pragma | AdviceLiteralStyle::DatabaseSetting => {
            let permits_line_feed = matches!(style, AdviceLiteralStyle::DatabaseSetting)
                && matches!(grammar.setting_text_literal, SettingTextLiteral::EscapePrefixRejectNul);
            if value.chars().any(|ch| match ch {
                '\n' => !permits_line_feed,
                '\0' | '\x1a' => !matches!(grammar.setting_text_literal, SettingTextLiteral::HexOnUnsafeBytes),
                _ => is_forbidden_sql_char(ch),
            }) {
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
pub(crate) mod tests {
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

    declare_advice_fragments! {
        const TEST_FRAGMENT_TABLE: &[AdviceFragment] = {
            DOT => ".",
            SPACE => " ",
            COMMA_SPACE => ", ",
            SEMICOLON => ";",
            NEWLINE => "\n",
            SINGLE_QUOTE => "'",
            OPEN_PAREN => "(",
            SPACE_OPEN_PAREN => " (",
            CLOSE_PAREN => ")",
            DESC => " DESC",
            GUIDANCE_ALTER_DB => "-- keep guidance comment\nALTER DATABASE ",
            SET_FILLFACTOR => " SET fillfactor = ",
            MEMORY_EQ_OPEN => ", memory = '",
            CREATE_INDEX_NL => "';\nCREATE INDEX ",
            ON_KW => " ON ",
            WHERE_CLAUSE => ") WHERE ",
            AND_LOG_OUTPUT => " AND log_output = ",
            ANALYZE_KW => "ANALYZE ",
            ALTER_DB => "ALTER DATABASE ",
            VACUUM_ANALYZE => "VACUUM ANALYZE;",
            SET_LOG_OUTPUT => " SET log_output = ",
            COMMENT_OPEN => " /* ",
            COMMENT_CLOSE => " */;",
        };
    }

    const TEST_FRAGMENTS: AdviceFragmentSet = AdviceFragmentSet::new(&[TEST_FRAGMENT_TABLE]);

    static TEST_SYNTAX: AdviceSyntax = AdviceSyntax {
        dot: DOT,
        space: SPACE,
        comma_space: COMMA_SPACE,
        semicolon: SEMICOLON,
        newline: NEWLINE,
        single_quote: SINGLE_QUOTE,
        open_paren: OPEN_PAREN,
        space_open_paren: SPACE_OPEN_PAREN,
        close_paren: CLOSE_PAREN,
        asc: None,
        desc: DESC,
        include_open: None,
        validate_constraint: None,
        rollback_prepared: None,
        end_session_note: None,
        deadlock_write_lock_hint: None,
        deadlock_rcsi: None,
        ddl: None,
    };

    struct QuoteDoubleDialect;
    impl Dialect for QuoteDoubleDialect {
        fn quote(&self, ident: &str) -> std::result::Result<String, crate::dialect::EmptyIdentifier> {
            TEST_GRAMMAR.quote_strict(ident)
        }
        fn advice_fragments(&self) -> AdviceFragmentSet {
            TEST_FRAGMENTS
        }
        fn advice_syntax(&self) -> Option<&'static AdviceSyntax> {
            Some(&TEST_SYNTAX)
        }
    }

    pub(crate) const fn test_grammar() -> GrammarProfile {
        GrammarProfile {
            editor_batch_word: None,
            editor_configuration_section: None,
            strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
            regular_identifier: crate::dialect::RegularIdentifier::ASCII_WORD,
            redact_pattern_operators: &[],
            compilation_recheck_directive: None,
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
        }
    }

    pub(crate) static TEST_GRAMMAR: GrammarProfile = test_grammar();

    fn granted_disclosure() -> SqlDisclosure {
        SqlDisclosure::at_publication(test_engine(), &GrantAll)
    }

    pub(crate) fn test_engine() -> crate::Engine {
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
            ignored_connection_options: &[],
            connection_auth_selector: None,
            connection_auth_selector_values: &[],
            unsupported_auth_selector_values: &[],
            application_intent_option: None,
            allows_redirect_target: None,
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
            cloud_discovery: None,
            read_safety: &READ_SAFETY,
        };
        static PLAN: PlanProfile = PlanProfile {
            plan_synthetic_targets: &[],
            plan_table_operators: &[],
            plan_safe_descriptions: &[],
            plan_object_labels: &[],
            system_relation: |_, _, _| false,
            logical_table_row_estimates: false,
            plan_work_threshold: |_| None,
            infer_unqualified_catalog_objects: false,
            date_cast_index_use: DateCastIndexUse::TreatAsWrapped,
            parallel_worker_rows: None,
            plan_export_flavor_labels: &[],
            coverage_wording: PlanCoverageWording { generic_override: None, regular: None },
            leading_wildcard_advice: None,
            non_sargable_advice: |_| crate::i18n::Message::from(""),
            statistics_advice: None,
            spill_advice: None,
            query_work: &PlanQueryWork::NONE,
            unsupported_format: None,
            deadlock_retry_detail: None,
            dialect: &QuoteDoubleDialect,
            parent_advice_kinds: &[],
            table_dialects: &[],
            native_plan_extension: None,
            native_plan_save_label: "",
            native_plan_save_hint: "",
            captured_parameters: None,
            primary_key_size_note: None,
            distributed_query_workers: false,
            plans_may_be_generic: false,
            plan_omits_filter_predicates: false,
            supports_plan_trigger_timings: false,
            deadlock_key_lookup_avoided_by_row_versions: false,
            deadlock_write_lock_hint_sql: "",
            has_uncosted_plan_sort_and_temp_steps: false,
            nested_loop_conditions_support_cross_join_inference: false,
            preserve_subplan_references: false,
            redact_parameter_type: None,
            xml_plan_redaction: None,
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
            plan_text_syntax: crate::plan::PlanTextSyntax::None,
            plan_sensitive_operators: &[],
        };
        static CATALOG: CatalogProfile = CatalogProfile {
            tables_dataset_proves_statistics_coverage: false,
            inactive_index_state: |_| IndexState::Active,
            before_an_index_change: |_, _| None,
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
            generated_column_clauses: None,
            fk_type_affinity: |_| None,
        };
        static CAPABILITIES: CapabilityProfile = CapabilityProfile {
            capability_labels: &[],
            estimated_plans_label: KEY,
            advisor_strips_database_prefix: false,
            foreign_key_requires_backing_index: false,
            requires_native_index_definition: false,
            query_log_status: None,
            index_write_accounting: IndexWriteAccounting::Changes,
            uuid_storage: None,
            evidence_presentation: EvidenceValues {
                storage_about: "",
                health_empty: "",
                generic_plan_context: "",
                statistics_freshness: StatisticsFreshness::Unavailable,
                statistics_absence_known: false,
                windowed_history: None,
                spill_hint: None,
                reads_hint: None,
                large_values_hint: None,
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
            supports_vacuum_and_not_valid_constraints: false,
            preserves_generated_index_name_case: false,
            every_index_matters: false,
            requires_sharding_for_index_catalog: false,
            counts_per_index_writes: false,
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
                statement_history: None,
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
            workload_window_start_is_exact_reset: false,
            strips_bracketed_database_prefix: false,
            rounds_windowed_workload_to_intervals: false,
            statement_digests_reset_with_table_counters: false,
            counter_start_override: |_| None,
            many_keys_phrase: |_| unreachable!(),
            bulk_insert_phrase: TextSpec { key: KEY, args: &[] },
            sequence_allocation_advice: |_| unreachable!(),
            undated_latest_deadlock: None,
            unstable_query_guidance: UnstableQueryGuidance {
                verify_log_key: "",
                storage_wait_key: "",
                referenced_lock: ReferencedKeyLockKind::Shared,
                can_log_slow_waits: false,
                storage_comparison: StorageWaitComparison::LogAndStorage,
            },
            replica_lag_kind: ReplicaLagKind::TransactionLogRedo,
            replica_table_write_counters_unavailable: false,
            storage_file_grouping: StorageFileGrouping::NamedFiles,
            connection_slot_uses_processes: None,
            session_wait_reports_lock_type: false,
            idle_in_transaction_prevention_advice: TextSpec { key: KEY, args: &[] },
            prepared_transaction_advice: None,
            reader_lock_advice: None,
            session_activity: crate::profile::default_session_activity,
            blocking_lock_kind: no_lock_kind,
            is_lock_wait_type: no_wait_match,
            is_reader_lock_wait: no_wait_match,
            start_times_round_to_ms: 0,
            lock_can_belong_to_session: crate::profile::no_session_lock,
            wait_log_category_meaning: TextSpec { key: KEY, args: &[] },
            wait_log_category_gist: TextSpec { key: KEY, args: &[] },
            explain_aggregate_run_variation: false,
            retains_statement_family_entries: false,
            monitoring: crate::MonitoringProfile::EMPTY,
            is_public_progress_phase: crate::profile::no_public_progress_text,
            is_public_progress_phase_basis: crate::profile::no_public_progress_text,
            is_public_progress_wait: crate::profile::no_public_progress_text,
        };
        static PRODUCTS: [crate::products::ProductDescriptor; 1] = [crate::products::ProductDescriptor {
            id: "advice-test",
            label: "AdviceTest",
            plan_format: KEY,
            prefix: None,
            wait_history_override: None,
            index_visibility: None,
            allows_set_persist: false,
            sequence_advice: None,
            histogram: None,
            slow_log_table_lock_time_counts_run: false,
            has_userstat_index_counters: false,
        }];
        static PROFILE: Profile = Profile {
            id: &ID,
            debug_name: "AdviceTest",
            products: &PRODUCTS,
            connection: &CONNECTION,
            plan: &PLAN,
            grammar: &TEST_GRAMMAR,
            catalog: &CATALOG,
            capabilities: &CAPABILITIES,
            reporting: &REPORTING,
        };
        Roster::new([&PROFILE], &[]).unwrap().require(&ID).unwrap()
    }

    #[test]
    fn advice_part_and_total_limits_apply_to_every_envelope_before_publication() {
        let numeric = AdvicePart::product_number(1);
        let expression = AdvicePart::UserExpression { text: "x".repeat(MAX_ADVICE_EXPRESSION_BYTES) };
        let mut at_count = vec![numeric.clone(); MAX_ADVICE_PARTS];
        let mut at_bytes = vec![expression; MAX_ADVICE_TOTAL_BYTES / MAX_ADVICE_EXPRESSION_BYTES];
        for parts in [&at_count, &at_bytes] {
            let valid = AdviceSql::from_parts(parts.clone());
            assert_eq!(serde_json::from_slice::<AdviceSql>(&serde_json::to_vec(&valid).unwrap()).unwrap(), valid);
        }
        at_count.push(numeric);
        at_bytes.push(AdvicePart::UserExpression { text: "x".into() });
        let giant = vec![AdvicePart::UserExpression { text: "x".repeat(MAX_ADVICE_EXPRESSION_BYTES + 1) }];
        for parts in [at_count, at_bytes, giant] {
            let sql = AdviceSql::from_parts(parts);
            let wire = serde_json::to_vec(&sql).unwrap();
            assert!(serde_json::from_slice::<AdviceSql>(&wire).is_err());
            assert!(serde_json::from_slice::<DeferredAdviceSql>(&wire).is_err());
            for nested in [
                SuggestedSql::advice(sql.clone()),
                SuggestedSql::Statement {
                    text: "SELECT 1".into(),
                    source: StatementSqlSource::User,
                    follow_up: Some(sql.clone()),
                },
            ] {
                assert!(serde_json::from_slice::<SuggestedSql>(&serde_json::to_vec(&nested).unwrap()).is_err());
            }
            for access in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
                assert!(sql.render(access, &QuoteDoubleDialect, &TEST_GRAMMAR).is_err());
                assert!(sql.redact(access, &QuoteDoubleDialect, &TEST_GRAMMAR).is_err());
            }
        }
    }

    #[test]
    fn suggested_sql_reads_either_shape_in_any_order_without_mixing_them() {
        let numeric = r#"{"parts":[{"value":7,"kind":"product-number"}],"kind":"advice"}"#;
        let parsed: SuggestedSql = serde_json::from_str(numeric).unwrap();
        assert_eq!(parsed, SuggestedSql::advice(AdviceSql::from_parts(vec![AdvicePart::product_number(7)])));
        let statement = r#"{"source":"user","text":"SELECT 1","kind":"statement"}"#;
        assert_eq!(serde_json::from_str::<SuggestedSql>(statement).unwrap(), SuggestedSql::user_statement("SELECT 1"));
        assert!(serde_json::from_str::<AdviceSql>("[[]]").is_err());
        assert!(serde_json::from_str::<DeferredAdviceSql>("[[]]").is_err());
        for malformed in [
            r#"["advice",[]]"#,
            r#"{"kind":"advice","parts":[],"text":"SELECT 1"}"#,
            r#"{"kind":"advice","parts":[],"follow_up":null}"#,
            r#"{"kind":"statement","text":"SELECT 1","source":"user","parts":null}"#,
            r#"{"kind":"advice","parts":[],"parts":[]}"#,
            r#"{"kind":"advice","parts":[{"kind":"product","text":"not registered"}]}"#,
        ] {
            assert!(serde_json::from_str::<SuggestedSql>(malformed).is_err(), "{malformed}");
        }
    }

    #[test]
    fn advice_sql_renders_all_part_kinds_at_granted_and_redacted_levels() {
        let mut b = AdviceSql::builder();
        b.fragment(GUIDANCE_ALTER_DB)
            .identifier("canary_prod_db", AdviceIdentifierQuote::Engine)
            .fragment(SET_FILLFACTOR)
            .number(85)
            .fragment(MEMORY_EQ_OPEN)
            .size(4, AdviceSizeUnit::Gigabytes)
            .fragment(CREATE_INDEX_NL)
            .identifier("ix_orders_status", AdviceIdentifierQuote::Engine)
            .fragment(ON_KW)
            .qualified_object(&["public", "orders"], &TEST_SYNTAX, AdviceIdentifierQuote::Engine)
            .fragment(SPACE_OPEN_PAREN)
            .identifier("status", AdviceIdentifierQuote::Engine)
            .fragment(WHERE_CLAUSE)
            .expression("tenant = 'canary_expr_secret'")
            .fragment(AND_LOG_OUTPUT)
            .shown_value("log to:pa55@host", AdviceLiteralStyle::Setting)
            .fragment(SEMICOLON);
        let advice = b.build();

        let granted = granted_disclosure().present_advice(&advice).unwrap();
        assert_eq!(
            granted,
            "-- keep guidance comment\nALTER DATABASE \"canary_prod_db\" SET fillfactor = 85, memory = '4GB';\nCREATE INDEX \"ix_orders_status\" ON \"public\".\"orders\" (\"status\") WHERE tenant = 'canary_expr_secret' AND log_output = 'log to:pa55@host';"
        );

        let redacted = advice.render(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        assert_eq!(
            redacted,
            "-- keep guidance comment\nALTER DATABASE \"canary_prod_db\" SET fillfactor = 85, memory = '4GB';\nCREATE INDEX \"ix_orders_status\" ON \"public\".\"orders\" (\"status\") WHERE tenant = '?' AND log_output = 'log to:…@host';"
        );
        let shared = advice.redact(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        assert_eq!(shared.render(AdviceDisclosure::Granted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap(), redacted);
        let mut argument = advice.in_a_sentence(&QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        crate::redact::redact_recorded_value(&mut argument, &|_| panic!("it isn't a text of the server"));
        assert_eq!(argument.render_text(), redacted, "a shared sentence hides nothing more of it");
        let wire = serde_json::to_string(&shared).unwrap();
        for canary in ["canary_expr_secret", "pa55"] {
            assert!(!redacted.contains(canary), "redacted advice leaked {canary}: {redacted}");
            assert!(!wire.contains(canary), "shared advice wire leaked {canary}: {wire}");
        }
    }

    #[test]
    fn advice_sql_refuses_bad_identifiers_wholly_and_rejects_legacy_string_wire_form() {
        for bad in ["", "bad\0name", "bad\nGO\nDROP", "bad\u{202E}bidi", &"a".repeat(MAX_ADVICE_IDENTIFIER_BYTES + 1)] {
            let mut b = AdviceSql::builder();
            b.fragment(ANALYZE_KW).identifier(bad, AdviceIdentifierQuote::Engine).fragment(SEMICOLON);
            let advice = b.build();
            assert!(
                advice.render(AdviceDisclosure::Granted, &QuoteDoubleDialect, &TEST_GRAMMAR).is_err(),
                "must refuse invalid schema identifier {bad:?}"
            );
            assert!(
                advice.render(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR).is_err(),
                "must refuse invalid schema identifier {bad:?} even at redacted level"
            );
        }

        // Saved/wire format must be typed parts, never a bare string.
        assert!(serde_json::from_str::<AdviceSql>("\"VACUUM ANALYZE;\"").is_err());
        assert!(serde_json::from_str::<SuggestedSql>("\"VACUUM ANALYZE;\"").is_err());

        // Forged and unscoped product fragments must always be refused on read.
        let forged = r#"{"kind":"advice","parts":[{"kind":"product","text":"SELECT 'x'"}]}"#;
        assert!(serde_json::from_str::<SuggestedSql>(forged).is_err());
        assert!(with_advice_fragments(TEST_FRAGMENTS, || serde_json::from_str::<SuggestedSql>(forged)).is_err());

        let typed = SuggestedSql::from_fragment(VACUUM_ANALYZE);
        let wire = serde_json::to_string(&typed).unwrap();
        assert!(wire.contains("\"parts\""), "wire form must carry typed parts: {wire}");
        // Unscoped read must fail even for a valid fragment string.
        assert!(serde_json::from_str::<SuggestedSql>(&wire).is_err());
        // Scoped read interns back to the exact static fragment.
        let decoded = with_advice_fragments(TEST_FRAGMENTS, || serde_json::from_str::<SuggestedSql>(&wire)).unwrap();
        assert_eq!(decoded, typed);
        let SuggestedSql::Advice(decoded_advice) = &decoded else { panic!("expected Advice") };
        let AdvicePart::Product { text } = &decoded_advice.parts()[0] else { panic!("expected Product") };
        assert!(std::ptr::eq(text.as_str(), VACUUM_ANALYZE.as_str()), "deserialized fragment must intern to static");
    }

    #[test]
    fn a_printed_record_hides_the_password_that_a_stored_one_keeps() {
        let stored: crate::ClientName = serde_json::from_str("\"password=pa55\"").unwrap();
        assert_eq!(serde_json::to_value(&stored).unwrap(), "password=pa55");
        for access in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
            let reader = AdvicePresentation::new(access, &QuoteDoubleDialect, &TEST_GRAMMAR);
            assert_eq!(present_json_value(&stored, reader).unwrap(), "password=…");
        }
    }

    #[test]
    fn advice_sql_redact_is_idempotent_zero_canary_and_presentation_switches_wire_to_string() {
        let mut b = AdviceSql::builder();
        b.fragment(ALTER_DB)
            .identifier("canary_secret_db", AdviceIdentifierQuote::Engine)
            .fragment(SET_LOG_OUTPUT)
            .setting_value_literal(&SettingValue::user("FILE,TABLE"), &TEST_SYNTAX)
            .fragment(COMMENT_OPEN)
            .setting_value_literal(&SettingValue::size(64, AdviceSizeUnit::Megabytes), &TEST_SYNTAX)
            .fragment(COMMENT_CLOSE);
        let advice = b.build();

        let redacted_once = advice.redact(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        let redacted_twice =
            redacted_once.redact(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        assert_eq!(redacted_once, redacted_twice, "AdviceSql::redact must be idempotent");
        let rendered_from_redacted =
            redacted_once.render(AdviceDisclosure::Granted, &QuoteDoubleDialect, &TEST_GRAMMAR).unwrap();
        assert_eq!(
            rendered_from_redacted,
            "ALTER DATABASE \"canary_secret_db\" SET log_output = 'FILE,TABLE' /* '64MB' */;"
        );

        // Presentation wrapper renders SQL as JSON string while default serialization keeps typed wire form.
        let suggested = SuggestedSql::advice(advice);
        let wire_val = serde_json::to_value(&suggested).unwrap();
        assert!(wire_val.is_object(), "default wire form must be object: {wire_val}");
        let presented_granted =
            present_json_value(&suggested, AdvicePresentation::granted(&QuoteDoubleDialect, &TEST_GRAMMAR)).unwrap();
        assert_eq!(
            presented_granted,
            serde_json::Value::String(
                "ALTER DATABASE \"canary_secret_db\" SET log_output = 'FILE,TABLE' /* '64MB' */;".into()
            )
        );
        let presented_redacted =
            present_json_value(&suggested, AdvicePresentation::redacted(&QuoteDoubleDialect, &TEST_GRAMMAR)).unwrap();
        assert_eq!(
            presented_redacted,
            serde_json::Value::String(
                "ALTER DATABASE \"canary_secret_db\" SET log_output = 'FILE,TABLE' /* '64MB' */;".into()
            )
        );
    }

    #[test]
    fn a_reader_nobody_described_sees_the_least_and_a_store_gets_everything() {
        let client: crate::ClientName = serde_json::from_value("Server=zz;Pwd=ZzqPw5hT2kWd".into()).unwrap();
        let written = || serde_json::to_string(&client).unwrap();
        let stored = written();
        assert!(stored.contains("ZzqPw5hT2kWd"));

        for_any_reader(|| {
            assert_eq!(active_presentation_disclosure(), Some(AdviceDisclosure::Redacted));
            assert!(active_presentation_state().is_none(), "nobody named an engine");
            assert!(!written().contains("ZzqPw5hT2kWd"));
        });
        with_presentation(AdvicePresentation::granted(&QuoteDoubleDialect, &TEST_GRAMMAR), || {
            for_any_reader(|| assert_eq!(active_presentation_disclosure(), Some(AdviceDisclosure::Granted)));
            for_the_store(|| {
                assert_eq!(active_presentation_disclosure(), None);
                assert_eq!(written(), stored);
            });
            assert_eq!(active_presentation_disclosure(), Some(AdviceDisclosure::Granted), "the reader is back");
            assert!(!written().contains("ZzqPw5hT2kWd"));
        });
        assert_eq!(active_presentation_disclosure(), None);
    }

    #[test]
    fn a_qualified_name_with_an_empty_part_is_refused() {
        for (parts, expected) in [
            (&["shop", "public", "orders"][..], Some("\"shop\".\"public\".\"orders\"")),
            (&["", "orders"], Some("\"orders\"")),
            (&["server", "shop", "public", "orders"], Some("\"server\".\"shop\".\"public\".\"orders\"")),
            (&["shop", "", "orders"], None),
            (&["server", "shop", "", "orders"], None),
            (&["shop", ""], None),
            (&["", "", "orders"], None),
            (&[""], None),
            (&[], None),
        ] {
            let mut b = AdviceSql::builder();
            b.relation(AdviceRelation::Parts(parts), &TEST_SYNTAX, AdviceIdentifierQuote::Engine);
            let sql = b.build();
            for disclosure in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
                let rendered = sql.render(disclosure, &QuoteDoubleDialect, &TEST_GRAMMAR).ok();
                assert_eq!(rendered.as_deref(), expected, "{parts:?}");
            }
            let shared = sql.redact(AdviceDisclosure::Redacted, &QuoteDoubleDialect, &TEST_GRAMMAR);
            assert_eq!(shared.is_ok(), expected.is_some(), "{parts:?}");
        }
    }

    #[test]
    fn with_engine_presentation_fails_closed_for_foreign_engine_absent_from_map() {
        struct ScopedAdvice {
            engine: EngineId,
            advice: AdviceSql,
        }
        impl Serialize for ScopedAdvice {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                with_engine_presentation(&self.engine, || self.advice.serialize(serializer))
            }
        }

        let advice = AdviceSql::from_fragment(VACUUM_ANALYZE);
        let foreign = ScopedAdvice { engine: EngineId::from_static("foreign"), advice: advice.clone() };

        // Active single-target presentation (`by_engine` empty): a nested foreign engine must fail
        // closed instead of inheriting the enclosing dialect/grammar.
        assert!(
            present_json_value(&foreign, AdvicePresentation::granted(&QuoteDoubleDialect, &TEST_GRAMMAR)).is_err(),
            "foreign engine must fail closed under present_json_value"
        );

        // Active presentation map containing only `alpha`: a nested `foreign` engine must fail closed.
        let alpha_id = EngineId::from_static("alpha");
        let alpha_target = AdvicePresentation::granted(&QuoteDoubleDialect, &TEST_GRAMMAR);
        assert!(
            present_json_value_with_map(&foreign, alpha_target, vec![(alpha_id.clone(), alpha_target)]).is_err(),
            "foreign engine absent from by_engine must fail closed instead of inheriting enclosing target"
        );

        // An engine registered in `by_engine` still renders cleanly.
        let registered = ScopedAdvice { engine: alpha_id, advice };
        let rendered =
            present_json_value_with_map(&registered, alpha_target, vec![(registered.engine.clone(), alpha_target)])
                .expect("registered engine renders");
        assert_eq!(rendered, serde_json::Value::String("VACUUM ANALYZE;".into()));
    }

    #[test]
    fn a_deadlock_keeps_a_whole_name_and_withholds_a_malformed_one() {
        for name in [
            "orders",
            "main.orders",
            "\"shop\".\"orders\"",
            "shop..orders",
            "shop.dbo.orders",
            "srv.shop.dbo.orders",
            "….orders",
            "sales-eu.dbo.Order Details",
            "bw.sap./BIC/FSALES",
            "sales-eu._log_",
        ] {
            assert_eq!(crate::plan::sanitize_deadlock_identifier(name, &TEST_GRAMMAR).as_deref(), Some(name));
        }

        // Malformed, empty-component, double-prefixed, path-like, BiDi/control/line-sep, and multi-token names are withheld.
        for bad in [
            "",
            "….",
            "….….orders",
            "canary_db...orders",
            "canary_db.",
            ".orders",
            "\"\".orders",
            "canary_db/orders",
            "canary_db\\orders",
            "canary_db\0.orders",
            "canary_db\u{202E}.orders",
            "canary_db\u{2028}.orders",
            "canary_db\u{2029}.orders",
            "a.b.c.d.e",
            "orders; DROP TABLE x",
            "sales-eu.dbo.Order Details = 7",
            "sales-eu.dbo.orders --note",
            "sales-eu.7",
            "sales-eu.orders-",
            "/private/var/orders",
        ] {
            assert_eq!(crate::plan::sanitize_deadlock_identifier(bad, &TEST_GRAMMAR), None, "`{bad}`");
        }
    }

    #[test]
    fn withheld_number_assigns_first_appearance_ordinals_and_shares_across_nested_frames() {
        assert_eq!(withheld_number("handle-a"), None);
        with_disclosure(AdviceDisclosure::Granted, || {
            assert_eq!(withheld_number("handle-a"), None);
        });

        for_any_reader(|| {
            assert_eq!(withheld_number("handle-z"), Some(1));
            assert_eq!(withheld_number("handle-a"), Some(2));
            assert_eq!(withheld_number("handle-z"), Some(1));
            with_disclosure(AdviceDisclosure::Redacted, || {
                assert_eq!(withheld_number("handle-a"), Some(2));
                assert_eq!(withheld_number("handle-m"), Some(3));
            });
            assert_eq!(withheld_number("handle-m"), Some(3));
            assert_eq!(for_the_store(|| withheld_number("handle-z")), None);
        });
    }

    /// Whoever reads a replica is told where to run a statement. If this were wrong, they would run a change where nobody can
    /// write, or go to the primary for a statement that works right there.
    #[test]
    fn a_statement_goes_to_the_primary_unless_its_engine_says_that_it_changes_no_data() {
        let fragments = TEST_FRAGMENTS.changing_no_data(&[SET_FILLFACTOR]);
        let runs_on_the_primary = |sql: &AdviceSql| fragments.changes_data(sql);
        assert!(runs_on_the_primary(&AdviceSql::from_fragment(VACUUM_ANALYZE)));
        assert!(!runs_on_the_primary(&AdviceSql::from_fragment(SET_FILLFACTOR)));
        let mut with_a_name = AdviceSql::builder();
        with_a_name.identifier("orders", AdviceIdentifierQuote::Engine).fragment(SET_FILLFACTOR);
        assert!(!runs_on_the_primary(&with_a_name.build()));
        let only_a_name = vec![AdvicePart::identifier("orders", AdviceIdentifierQuote::Engine)];
        assert!(runs_on_the_primary(&AdviceSql::from_parts(only_a_name)), "nobody said that it changes nothing");
    }
}
