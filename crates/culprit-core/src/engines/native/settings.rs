//! Setting formats own their projections, version evidence and any additional source scope.

use super::{native_spec_for_id, registry};
use crate::telemetry::{CollectionDescription, NativeSettingsFormat};
use culprit_model::{MeasurementScope, catalog::Setting, products::ProductDescriptor};
use culprit_protocol::{CollectionSubject, NativeReadContext, SourcePartition, settings::SettingObservation};

pub trait NativeSettings: Send + Sync {
    fn project(&self, format: NativeSettingsFormat, observation: &SettingObservation) -> Option<Setting>;

    fn product_version(&self, format: NativeSettingsFormat, version: &str) -> Option<(&'static str, String)>;

    fn product_label(&self, _format: NativeSettingsFormat, product: &ProductDescriptor, version: &str) -> String {
        format!("{} {version}", product.label)
    }

    /// Where these settings belong. `None` if the read doesn't say whose they are.
    fn partition<'a>(&self, _: NativeSettingsFormat, read: &'a NativeReadContext) -> Option<&'a SourcePartition> {
        read.names_its_instance().then_some(&SourcePartition::Target)
    }

    fn claims_source(&self, _source: &str) -> bool {
        false
    }

    fn permits_source(&self, _source: &str, _subject: &CollectionSubject) -> bool {
        false
    }

    fn accepts(&self, _source: &CollectionDescription, row: &SettingObservation) -> bool {
        accepts_plain(row)
    }
}

/// A plain row may never borrow a resource scope or source declared by another engine.
fn accepts_plain(row: &SettingObservation) -> bool {
    row.is_valid()
        && row.scope != MeasurementScope::Pool
        && !<dyn NativeSettings>::any_engine_claims_settings_source(&row.source)
}

impl dyn NativeSettings {
    pub(crate) fn for_format(format: NativeSettingsFormat) -> Option<&'static dyn NativeSettings> {
        registry::builtin().select(&format.engine(), |entry| entry.settings())
    }

    pub(crate) fn accepts_setting(source: &CollectionDescription, row: &SettingObservation) -> bool {
        native_spec_for_id(&source.target.engine())
            .settings()
            .map_or_else(|| accepts_plain(row), |policy| policy.accepts(source, row))
    }

    fn any_engine_claims_settings_source(source: &str) -> bool {
        registry::builtin()
            .entries()
            .filter_map(|entry| entry.spec.settings())
            .any(|policy| policy.claims_source(source))
    }

    pub(crate) fn permits_any_settings_source(source: &str, subject: &CollectionSubject) -> bool {
        if let CollectionSubject::Shared { resource } = subject {
            return native_spec_for_id(&resource.engine)
                .settings()
                .is_some_and(|policy| policy.permits_source(source, subject));
        }
        registry::builtin()
            .entries()
            .filter_map(|entry| entry.spec.settings())
            .any(|policy| policy.permits_source(source, subject))
    }
}
