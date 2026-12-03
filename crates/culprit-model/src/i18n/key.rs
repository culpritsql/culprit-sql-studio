//! Catalog lookup keys. Native callers can also use keys supplied by plugins and saved messages.

#[cfg(not(culprit_browser_catalog))]
pub type CatalogKey<'a> = &'a str;
#[cfg(not(culprit_browser_catalog))]
pub type StoredCatalogKey = String;

#[cfg(culprit_browser_catalog)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct BrowserCatalogKey<'a>(pub(super) &'a str);
#[cfg(culprit_browser_catalog)]
pub type CatalogKey<'a> = BrowserCatalogKey<'a>;
#[cfg(culprit_browser_catalog)]
pub type StoredCatalogKey = CatalogKey<'static>;

#[cfg(culprit_browser_catalog)]
impl<'a> BrowserCatalogKey<'a> {
    /// The catalog name for display or serialization outside a lookup.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

#[cfg(culprit_browser_catalog)]
impl std::fmt::Display for BrowserCatalogKey<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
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
pub fn catalog_key_text(key: CatalogKey<'_>) -> &str {
    key
}

#[cfg(culprit_browser_catalog)]
pub fn catalog_key_text(key: CatalogKey<'_>) -> &str {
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
