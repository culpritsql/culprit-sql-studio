//! What an engine knows about the settings that it saves.
//!
//! Its products can keep different settings, or tell their version in different ways. So an engine may save its settings
//! in more than one format. The saved format says how to read a row, and which product the server is.
use culprit_model::{DatabaseIdentity, Engine, Platform, ServerInfo, catalog::Setting, products::ProductDescriptor};
use culprit_protocol::{
    NativeReadContext, SourcePartition,
    settings::{RecordedConfiguration, SettingObservation},
};

/// Longer than any server's version. A saved text beyond it isn't one.
const MAX_VERSION_BYTES: usize = 128;

/// The answers for one of the formats in which an engine saves its settings.
pub trait OwnSettings: Copy {
    /// `None` for a row that this format doesn't have, and for one without a value.
    fn project(self, row: &SettingObservation) -> Option<Setting>;

    /// The product's ID and its version, from the text that the server gave. `None` for a text that no server with this
    /// format gives.
    fn product_version(self, version: &str) -> Option<(&'static str, String)>;

    /// The server's name for a person, with the version if it helps.
    fn product_label(self, product: &ProductDescriptor, version: &str) -> String;

    /// `None` if the format doesn't tell where the server runs.
    fn platform(self) -> Option<Platform>;

    /// Whose settings these are. `None` if the read doesn't say it.
    fn partition(self, read: &NativeReadContext) -> Option<&SourcePartition>;

    /// Whether the server works by this setting now, so that advice can rest on it. A standby doesn't use what only its
    /// primary needs. `None` if the row doesn't say what the server itself is set to.
    fn governs(self, row: &SettingObservation, database_writable: Option<bool>) -> Option<bool>;
}

/// One read of all settings, as a collector saved it.
pub struct SavedSettings<'a> {
    pub version: &'a str,
    pub rows: Vec<&'a SettingObservation>,
    /// Whether the read reached its last row.
    pub complete: bool,
    pub acquisition: &'a NativeReadContext,
    pub database: Option<&'a DatabaseIdentity>,
}

/// For an engine whose own checks judge the settings together with how and where they were read.
pub trait KeepsSettings: Sized {
    /// The settings for a report, and the engine's fact of the whole read. `None` if these rows aren't such a read.
    fn keep(read: SavedSettings<'_>) -> Option<(RecordedConfiguration, Self)>;
}

pub fn product_version(format: impl OwnSettings, version: &str) -> Option<(&'static str, String)> {
    let may_be_one = !version.is_empty() && version.len() <= MAX_VERSION_BYTES && version.is_ascii();
    may_be_one.then(|| format.product_version(version))?
}

/// Name the server's product and version as its settings tell them. A server stays as it is if they don't tell a product
/// of this engine.
pub fn describe_server(format: impl OwnSettings, version: &str, server: &mut ServerInfo, engine: Engine) -> bool {
    let Some((id, version)) = product_version(format, version) else { return false };
    let Some(product) = engine.spec().products().iter().find(|product| product.id == id) else { return false };
    server.product = format.product_label(product, &version);
    server.version = version;
    true
}

#[cfg(test)]
mod tests;
