//! What Culprit says, in the reader's language. Templates live in owner fragments, and build.rs assembles the
//! languages from those fragments and their central metadata. A missing translation falls back to English.
//!
//! Code asks for a message by key with [`t!`]: `t!("check.heavy_query.title", handle = handle, share = share)`. The
//! language is the one [`scope`] set for the work on this thread (analysis runs on one thread), English otherwise.
//! Messages use a subset of ICU MessageFormat, the same as the app's (`app/src/lib/message-format.ts`), checked by the
//! shared cases in `locales/.tests/messages.json`: `{name}`, `{n, plural, =0 {..} one {# ..} other {..}}` and
//! `{v, select, .. other {..}}`.

mod admission;
mod async_scope;
mod key;
mod language_code;
mod localized_text;
mod message;
mod plural;
mod recorded;
mod recording;
mod report_text;

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

pub use async_scope::scope_async;
pub use key::{
    CatalogKey, StoredCatalogKey, borrow_catalog_key, catalog_key_belongs_to, catalog_key_text, store_catalog_key,
};
pub use language_code::is_language_code;
pub use localized_text::LocalizedText;
#[cfg(test)]
pub(crate) use message::parse;
pub use message::{Arg, LabelPosition, argument_kinds, format_message, format_number, select_only_branches};
pub use plural::PluralRule;
#[cfg(not(culprit_browser_catalog))]
pub(crate) use recorded::MessageLeaf;
pub(crate) use recorded::MessageLeafMut;
pub use recorded::{Message, MessageKeyword, MessageValue, MessageWord};
pub(crate) use recording::token;
pub use recording::{Recording, recipe, record};
pub use report_text::ReportText;

mod embedded_catalog {
    include!(concat!(env!("OUT_DIR"), "/catalogs.rs"));
}
#[cfg(culprit_browser_catalog)]
use embedded_catalog::CATALOGS;
#[cfg(not(culprit_browser_catalog))]
pub(crate) use embedded_catalog::CATALOGS;

#[cfg(culprit_browser_catalog)]
include!(concat!(env!("OUT_DIR"), "/catalog_policy.rs"));
// Re-export the included macro by name so Model can also use it through a path.
#[cfg(culprit_browser_catalog)]
#[doc(hidden)]
pub use __browser_catalog_key as checked_browser_key;

// Bind these in Model so downstream macro expansions use the real core macros.
#[doc(hidden)]
pub mod catalog_diagnostics {
    pub use ::core::assert;
    #[cfg(culprit_browser_catalog)]
    pub use ::core::{compile_error, concat, stringify};
}

/// A language Culprit can speak: its catalog's messages and how it writes numbers.
#[cfg_attr(not(culprit_browser_catalog), derive(Debug))]
pub struct Lang {
    pub code: String,
    /// Its own name for itself ("Español").
    pub name: String,
    /// Its name in English ("Spanish").
    pub english_name: String,
    pub plural: PluralRule,
    pub decimal: String,
    pub group: String,
    pub direction: String,
    messages: HashMap<String, String>,
}

impl Lang {
    /// The message for `key` in this language, if it has one.
    #[cfg(not(culprit_browser_catalog))]
    pub fn message(&self, key: &str) -> Option<&str> {
        self.message_by_text(key)
    }

    fn message_by_text(&self, key: &str) -> Option<&str> {
        self.messages.get(key).map(String::as_str)
    }

    /// Every key this language has a message for.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.messages.keys().map(String::as_str)
    }

    fn parse(code: &str, text: &str) -> Result<Lang, String> {
        let value: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("{code}.json: {e}"))?;
        let object = value.as_object().ok_or_else(|| format!("{code}.json: not an object"))?;
        let meta = object.get("_meta").and_then(|m| m.as_object()).ok_or_else(|| format!("{code}.json: no _meta"))?;
        let field = |name: &str| {
            meta.get(name)
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| format!("{code}.json: _meta.{name}"))
        };
        let rule = field("plural")?;
        let plural = PluralRule::for_locale(&rule).ok_or_else(|| format!("{code}.json: unknown plural rule {rule}"))?;
        let direction = meta.get("direction").and_then(|v| v.as_str()).unwrap_or("ltr");
        if !matches!(direction, "ltr" | "rtl") {
            return Err(format!("{code}.json: unknown direction {direction}"));
        }
        let mut messages = HashMap::new();
        for (key, message) in object.iter().filter(|(key, _)| key.as_str() != "_meta") {
            let message = message.as_str().ok_or_else(|| format!("{code}.json: {key} is not text"))?;
            messages.insert(key.clone(), message.to_string());
        }
        Ok(Lang {
            code: code.to_string(),
            name: field("name")?,
            english_name: field("english_name")?,
            plural,
            decimal: field("decimal")?,
            group: field("group")?,
            direction: direction.to_string(),
            messages,
        })
    }
}

#[cfg(any(culprit_browser_catalog, test))]
fn browser_catalog_payload(text: &str) -> Option<&str> {
    let (length, rest) = text.split_once(':')?;
    if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    rest.get(..length.parse::<usize>().ok()?)
}

/// Every language the build compiled in, by code. A catalog that doesn't read is left out (its test fails).
fn all() -> &'static HashMap<String, Arc<Lang>> {
    static ALL: OnceLock<HashMap<String, Arc<Lang>>> = OnceLock::new();
    ALL.get_or_init(|| {
        CATALOGS
            .iter()
            .filter_map(|(code, text)| {
                #[cfg(culprit_browser_catalog)]
                let text = browser_catalog_payload(text.strip_prefix(BROWSER_CATALOG_MARKER)?)?;
                Lang::parse(code, text).ok().map(|lang| (code.to_string(), Arc::new(lang)))
            })
            .collect()
    })
}

/// English: the source of every message, and what any other language falls back to.
pub fn english() -> Arc<Lang> {
    all().get("en").cloned().expect("locales/en.json is compiled in")
}

/// True when `key` is a compiled-in catalog message key.
pub fn has_registered_catalog_key(key: &str) -> bool {
    english().message_by_text(key).is_some()
}

/// Declared `select`-only branches for a registered catalog key, or `None` when `key` is unregistered.
pub fn catalog_select_branches(
    key: &str,
) -> Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>> {
    let english = english();
    let template = english.message_by_text(key)?;
    message::select_only_branches(template).ok()
}

/// The language with `code`, if Culprit has its catalog.
pub fn language(code: &str) -> Option<Arc<Lang>> {
    all().get(code).cloned()
}

/// Every language Culprit has, English first, then by their own names.
pub fn languages() -> Vec<Arc<Lang>> {
    let mut out: Vec<Arc<Lang>> = all().values().cloned().collect();
    out.sort_by(|a, b| (a.code != "en").cmp(&(b.code != "en")).then_with(|| a.name.cmp(&b.name)));
    out
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<Lang>>> = const { RefCell::new(None) };
}

/// The language active in this scope, else English.
pub fn current() -> Arc<Lang> {
    CURRENT.with(|c| c.borrow().clone()).unwrap_or_else(english)
}

/// The immutable language selected at a request boundary. Clones can render on separate workers.
#[derive(Clone)]
pub struct LanguageContext {
    language: Arc<Lang>,
}

impl Default for LanguageContext {
    fn default() -> Self {
        Self::english()
    }
}

impl LanguageContext {
    /// Resolve a catalog code, returning `None` when that catalog is unavailable.
    pub fn try_new(code: &str) -> Option<Self> {
        language(code).map(|language| Self { language })
    }

    /// Resolve a catalog code, using English when that catalog is unavailable.
    pub fn new(code: &str) -> Self {
        Self::try_new(code).unwrap_or_else(Self::english)
    }

    /// English, the default language when no caller selects another.
    pub fn english() -> Self {
        Self { language: english() }
    }

    /// Capture the language active in the current scope (or English).
    pub fn current() -> Self {
        Self { language: current() }
    }

    pub fn code(&self) -> &str {
        &self.language.code
    }

    pub fn language(&self) -> &Lang {
        &self.language
    }

    pub fn format_number(&self, number: f64) -> String {
        format_number(number, &self.language)
    }

    /// Run synchronous work in this language, restoring the thread's previous language on exit.
    pub fn run<R>(&self, f: impl FnOnce() -> R) -> R {
        self.with_formatters(f)
    }

    /// Poll asynchronous work in this language, restoring the polling thread's language before each yield.
    pub async fn run_async<F: std::future::Future>(&self, future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|context| self.with_formatters(|| future.as_mut().poll(context))).await
    }

    /// Render a key in this request, then English, then its raw spelling.
    pub fn t(&self, key: CatalogKey<'_>, args: &[(&str, Arg)]) -> String {
        let key = catalog_key_text(key);
        let lang = &self.language;
        if let Some(message) = lang.message_by_text(key) {
            return format_message(message, args, lang);
        }
        let fallback = english();
        let Some(message) = fallback.message_by_text(key) else { return key.to_owned() };
        let rendered = format_message(message, args, &fallback);
        if lang.direction == "rtl" { format!("\u{2066}{rendered}\u{2069}") } else { rendered }
    }

    // Recorded number, unit and date arguments still use the synchronous Model formatters.
    // Pin their request language for the duration of rendering, with no process setting change.
    pub(super) fn with_formatters<R>(&self, f: impl FnOnce() -> R) -> R {
        struct Restore(Option<Arc<Lang>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let previous = self.0.take();
                CURRENT.with(|c| *c.borrow_mut() = previous);
            }
        }
        let _restore = Restore(CURRENT.with(|c| c.borrow_mut().replace(self.language.clone())));
        f()
    }
}

/// Run `f` with its messages in `code` (English for a language Culprit doesn't have), restoring the language before.
pub fn scope<R>(code: &str, f: impl FnOnce() -> R) -> R {
    LanguageContext::new(code).with_formatters(f)
}

/// Render in the active scoped language (or English). Request boundaries pass a [`LanguageContext`].
pub fn t(key: CatalogKey<'_>, args: &[(&str, Arg)]) -> String {
    #[cfg(not(culprit_browser_catalog))]
    if let Some(token) = recording::message_token(key, args) {
        return token;
    }
    LanguageContext::current().t(key, args)
}

/// The argument names the English template of `key` uses, or `None` when English has no such key
/// or its template does not parse. Other languages are required to use the same names.
pub(crate) fn english_argument_names(key: &str) -> Option<std::collections::BTreeSet<String>> {
    let english = english();
    let template = english.message_by_text(key)?;
    argument_kinds(template).ok().map(|kinds| kinds.into_keys().collect())
}

/// True iff `value` equals the exact catalog text of `key` in any bundled language.
pub fn matches_catalog_phrase(key: CatalogKey<'_>, value: &str) -> bool {
    let key_str = catalog_key_text(key);
    all().values().any(|lang| lang.message_by_text(key_str) == Some(value))
}

/// True iff `value` matches the catalog template of `key` in any bundled language, with every
/// `{placeholder}` filled solely by a signed 64-bit ASCII integer.
pub fn matches_catalog_signed_ints(key: CatalogKey<'_>, value: &str) -> bool {
    let key_str = catalog_key_text(key);
    all()
        .values()
        .any(|lang| lang.message_by_text(key_str).is_some_and(|template| template_matches_signed_ints(template, value)))
}

fn template_matches_signed_ints(template: &str, value: &str) -> bool {
    let mut tpl = template;
    let mut val = value;
    let mut placeholders = 0usize;
    while let Some(open) = tpl.find('{') {
        let literal = &tpl[..open];
        let Some(after_literal) = val.strip_prefix(literal) else { return false };
        let Some(close_rel) = tpl[open + 1..].find('}') else { return false };
        let placeholder = &tpl[open + 1..open + 1 + close_rel];
        if placeholder.is_empty() || !placeholder.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        let bytes = after_literal.as_bytes();
        let mut idx = usize::from(bytes.first() == Some(&b'-'));
        let digit_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == digit_start || idx > 20 || after_literal[..idx].parse::<i64>().is_err() {
            return false;
        }
        val = &after_literal[idx..];
        tpl = &tpl[open + 1 + close_rel + 1..];
        placeholders += 1;
    }
    placeholders > 0 && val == tpl
}

/// `key!("common.noun.time")`: a message key handed on rather than said here (to [`t`] later, by the code it is given
/// to). It is the key itself; the macro marks it as one, so the catalogs' tests know it is used.
#[cfg(not(culprit_browser_catalog))]
#[macro_export]
macro_rules! key {
    ($key:literal) => {
        $key
    };
}

/// Mark a literal message key and verify its presence in the browser catalog.
#[cfg(culprit_browser_catalog)]
#[macro_export]
macro_rules! key {
    ($key:tt) => {
        $crate::catalog_key!($key).as_str()
    };
}

/// `t!("key", name = value, ...)`: the message `key` in the current language, with each value as its named argument
/// (text as it is; a number for `plural` or in the language's digits).
#[macro_export]
macro_rules! t {
    ($key:tt $(, $name:ident = $value:expr)* $(,)?) => {
        $crate::i18n::t($crate::catalog_key!($key), &[$((stringify!($name), $crate::i18n::Arg::from($value))),*])
    };
}

#[cfg(test)]
mod tests;
