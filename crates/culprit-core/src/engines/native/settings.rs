//! The sources of settings beside those of a server: whose they are, and which rows they may bring.

use super::{native_spec_for_id, registry};
use crate::telemetry::CollectionDescription;
use culprit_model::MeasurementScope;
use culprit_protocol::{CollectionSubject, settings::SettingObservation};

pub trait NativeSettings: Send + Sync {
    fn claims_source(&self, source: &str) -> bool;

    fn permits_source(&self, source: &str, subject: &CollectionSubject) -> bool;

    fn accepts(&self, source: &CollectionDescription, row: &SettingObservation) -> bool;
}

/// A plain row may never borrow a resource scope or source declared by another engine.
fn accepts_plain(row: &SettingObservation) -> bool {
    row.is_valid()
        && row.scope != MeasurementScope::Pool
        && !<dyn NativeSettings>::any_engine_claims_settings_source(&row.source)
}

impl dyn NativeSettings {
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
