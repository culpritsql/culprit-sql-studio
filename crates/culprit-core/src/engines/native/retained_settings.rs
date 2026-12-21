//! Interpret retained setting rows and identify the original measurements behind each finding.

use crate::{
    Observation,
    telemetry::{NativeSettingsContext, TelemetryRecord},
};
use culprit_evidence::original_projection::settings::recorded::RecordedSettings;
use culprit_model::{catalog::Setting, derived_diagnosis::DerivedContextIssue};
use culprit_protocol::settings::{RecordedConfiguration, SettingObservation};

/// The optional native observation and the portable rows must come from the same retained read.
pub struct PreparedSettings {
    pub recorded: RecordedConfiguration,
    pub native: Option<Observation>,
}

impl PreparedSettings {
    pub(crate) fn plain(captured: &RecordedSettings<'_, TelemetryRecord>) -> Self {
        Self { recorded: captured.project_rows(), native: None }
    }
}

pub trait NativeRetainedSettings: Send + Sync {
    /// Plain snapshots require an explicit native converter. An acquisition's
    /// settings format or a declared read takes precedence when present.
    fn plain_projection(&self) -> Option<crate::engines::PlainSettingProjection> {
        None
    }

    fn prepare(
        &self,
        _metadata: &NativeSettingsContext,
        captured: &RecordedSettings<'_, TelemetryRecord>,
        _database: Option<&culprit_model::DatabaseIdentity>,
    ) -> culprit_model::Result<PreparedSettings> {
        Ok(PreparedSettings::plain(captured))
    }

    /// The catalog caller has verified the settings format against the target engine.
    fn catalog_advice(
        &self,
        context: &NativeSettingsContext,
        value: &SettingObservation,
        _database_writable: Option<bool>,
    ) -> Result<Option<Setting>, DerivedContextIssue> {
        context.project(value).map(Some).ok_or(DerivedContextIssue::PartialCatalog)
    }

    /// Bind one finding to its original measurement. Engines whose checks
    /// combine several fields declare those inputs with the check.
    fn supplies_evidence(&self, setting: &SettingObservation, subject: &str) -> bool {
        use culprit_model::MeasurementScope;
        setting.name == subject
            && matches!(setting.scope, MeasurementScope::Server | MeasurementScope::Node | MeasurementScope::Database)
    }
}

impl NativeRetainedSettings for super::Portable {}
