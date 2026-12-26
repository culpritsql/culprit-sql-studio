//! What an engine knows about the settings that it saves.
//!
//! Its products can keep different settings, or tell their version in different ways. So an engine may save its settings
//! in more than one format. The saved format says how to read a row, and which product the server is.
use culprit_model::{Engine, Platform, ServerInfo, catalog::Setting, products::ProductDescriptor};
use culprit_protocol::{NativeReadContext, SourcePartition, settings::SettingObservation};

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
