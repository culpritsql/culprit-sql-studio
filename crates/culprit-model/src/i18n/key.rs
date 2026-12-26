//! Catalog lookup keys. Native callers can also use keys supplied by plugins and saved messages.

#[cfg(not(culprit_browser_catalog))]
pub type CatalogKey<'a> = &'a str;
#[cfg(not(culprit_browser_catalog))]
pub type StoredCatalogKey = String;

/// The browser has no catalog to look a key up in. Each key brings its English message, so the linker keeps a message
/// only for a function that is in the module.
#[cfg(culprit_browser_catalog)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct BrowserCatalogKey<'a>(
    #[engine_owners(ignore = "a key and its message name no engine")] pub(super) &'a EnglishMessage,
);
#[cfg(culprit_browser_catalog)]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct EnglishMessage {
    pub(super) key: &'static str,
    pub(super) text: &'static str,
}
#[cfg(culprit_browser_catalog)]
pub type CatalogKey<'a> = BrowserCatalogKey<'a>;
#[cfg(culprit_browser_catalog)]
pub type StoredCatalogKey = CatalogKey<'static>;

#[cfg(culprit_browser_catalog)]
impl<'a> BrowserCatalogKey<'a> {
    /// The catalog name for display or serialization outside a lookup.
    pub const fn as_str(&self) -> &'a str {
        self.0.key
    }

    pub(super) const fn english(self) -> &'a str {
        self.0.text
    }
}

#[cfg(culprit_browser_catalog)]
impl serde::Serialize for BrowserCatalogKey<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(culprit_browser_catalog)]
impl std::fmt::Display for BrowserCatalogKey<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

// Shared structures still implement Deserialize in the browser. Incoming data cannot mint a catalog key.
#[cfg(culprit_browser_catalog)]
impl<'de> serde::Deserialize<'de> for BrowserCatalogKey<'_> {
    fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        Err(serde::de::Error::custom("browser catalog keys require a checked literal"))
    }
}

#[cfg(not(culprit_browser_catalog))]
pub const fn catalog_key_text(key: CatalogKey<'_>) -> &str {
    key
}

#[cfg(culprit_browser_catalog)]
pub const fn catalog_key_text(key: CatalogKey<'_>) -> &str {
    key.as_str()
}

#[cfg(not(culprit_browser_catalog))]
pub fn borrow_catalog_key(key: &StoredCatalogKey) -> CatalogKey<'_> {
    key
}

#[cfg(culprit_browser_catalog)]
pub fn borrow_catalog_key(key: &StoredCatalogKey) -> CatalogKey<'static> {
    *key
}

#[cfg(not(culprit_browser_catalog))]
pub fn store_catalog_key(key: CatalogKey<'_>) -> StoredCatalogKey {
    key.to_owned()
}

#[cfg(culprit_browser_catalog)]
pub fn store_catalog_key(key: CatalogKey<'static>) -> StoredCatalogKey {
    key
}

/// Mark a literal used for catalog lookup. Browser builds require the key to be embedded.
#[cfg(not(culprit_browser_catalog))]
#[macro_export]
macro_rules! catalog_key {
    ($key:literal) => {
        $key
    };
}

#[cfg(culprit_browser_catalog)]
#[macro_export]
macro_rules! catalog_key {
    ($key:tt) => {
        $crate::i18n::checked_browser_key!($key)
    };
}

/// Check membership without exposing the ordering of keys or constructing a lookup token.
#[doc(hidden)]
pub const fn catalog_key_belongs_to(owner: &str, key: &str) -> bool {
    use std::cmp::Ordering::*;
    let entries = super::embedded_catalog::CATALOG_KEY_OWNERS;
    let (mut first, mut end) = (0, entries.len());
    while first < end {
        let middle = first + (end - first) / 2;
        let (candidate, actual_owner) = entries[middle];
        match compare_text(candidate, key) {
            Less => first = middle + 1,
            Greater => end = middle,
            Equal => return matches!(compare_text(actual_owner, owner), Equal),
        }
    }
    false
}

const fn compare_text(left: &str, right: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    let (left, right) = (left.as_bytes(), right.as_bytes());
    let mut i = 0;
    while i < left.len() && i < right.len() {
        if left[i] < right[i] {
            return Less;
        }
        if left[i] > right[i] {
            return Greater;
        }
        i += 1;
    }
    if left.len() < right.len() {
        Less
    } else if left.len() > right.len() {
        Greater
    } else {
        Equal
    }
}

/// Name an owner's English message. The key must belong to that owner's fragment at compile time.
///
/// The result is a normal lookup key and can be passed to a renderer or recorded in a message.
/// In the browser it also has to be in the browser catalog manifest.
///
/// ```compile_fail
/// let _ = culprit_model::owner_catalog_key!("feature.plans", "common.duration.ms");
/// ```
#[macro_export]
macro_rules! owner_catalog_key {
    ($owner:literal, $key:tt) => {{
        const KEY: $crate::i18n::CatalogKey<'static> = {
            let key = $crate::catalog_key!($key);
            $crate::i18n::catalog_diagnostics::assert!(
                $crate::i18n::catalog_key_belongs_to($owner, $crate::i18n::catalog_key_text(key)),
                "Catalog key does not belong to this owner. Check the fragment and dev/catalog-owners.toml.",
            );
            key
        };
        KEY
    }};
}
