//! PostgreSQL owns a settings cohort's version, point validity and advice.
use culprit_protocol::settings::{SettingNature, SettingObservation};
use std::collections::BTreeSet;

use culprit_model::{DatabaseIdentity, MeasurementScope, SharedResourceKind, catalog::Setting};
use culprit_postgres_portable::ID;
use culprit_protocol::{NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::applies_to_role;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PostgresSettingsFormat {
    PostgresSettings,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = ID)]
pub struct PostgresSettingsContext {
    pub format: PostgresSettingsFormat,
    pub version: String,
}

impl PostgresSettingsContext {
    pub fn new(version: String) -> Self {
        Self { format: PostgresSettingsFormat::PostgresSettings, version }
    }

    pub fn is_valid(&self) -> bool {
        super::normalize_version(&self.version).is_some()
    }

    pub fn project(&self, observation: &impl PostgresSettingRow) -> Option<Setting> {
        self.is_valid().then(|| observation.to_postgres_setting()).flatten()
    }
}

/// A host settings record supplies only its intrinsic validity and observed native fields.
pub trait PostgresSettingRow {
    fn postgres_setting_fields(&self) -> SettingsFields<'_>;

    /// Project the observed native value independently of catalog completeness and action authority.
    fn to_postgres_setting(&self) -> Option<Setting> {
        project(self.postgres_setting_fields())
    }

    /// The observed recovery role is independent of session write permission.
    /// Keep a standby's raw facts without diagnosing primary-only maintenance there.
    fn to_postgres_setting_for_role(&self, database_writable: Option<bool>) -> Option<Setting> {
        let fields = self.postgres_setting_fields();
        if !applies_to_role(fields.name, database_writable) {
            return None;
        }
        project(fields)
    }
}

impl PostgresSettingRow for SettingObservation {
    fn postgres_setting_fields(&self) -> SettingsFields<'_> {
        SettingsFields {
            valid: self.is_valid(),
            configuration: self.nature == SettingNature::Configuration,
            source: &self.source,
            namespace: &self.namespace,
            name: &self.name,
            scope: self.scope,
            current: self.value_in_use.as_deref().or(self.value.as_deref()),
            unit: self.unit.as_deref(),
            default: self.default_value.as_deref(),
        }
    }
}

impl PostgresSettingRow for crate::family::settings::SettingRow {
    fn postgres_setting_fields(&self) -> SettingsFields<'_> {
        use crate::family::settings::{NAMESPACE, SOURCE};
        use culprit_model::{catalog::MAX_NATIVE_SETTING_VALUE_BYTES, ids::valid_evidence_key};
        let values = [
            self.setting.as_deref(),
            self.unit.as_deref(),
            self.boot_value.as_deref(),
            Some(self.context.as_str()),
            Some(self.source.as_str()),
        ];
        SettingsFields {
            valid: valid_evidence_key(&self.name)
                && values.into_iter().flatten().all(|value| value.len() <= MAX_NATIVE_SETTING_VALUE_BYTES),
            configuration: true,
            source: SOURCE,
            namespace: NAMESPACE,
            name: &self.name,
            scope: self.scope(MeasurementScope::Server),
            current: self.setting.as_deref(),
            unit: self.unit.as_deref(),
            default: self.boot_value.as_deref(),
        }
    }
}

pub struct SettingsFields<'a> {
    pub valid: bool,
    pub configuration: bool,
    pub source: &'a str,
    pub namespace: &'a str,
    pub name: &'a str,
    pub scope: MeasurementScope,
    pub current: Option<&'a str>,
    pub unit: Option<&'a str>,
    pub default: Option<&'a str>,
}

pub fn project(fields: SettingsFields<'_>) -> Option<Setting> {
    if !fields.valid
        || !fields.configuration
        || !matches!(fields.scope, MeasurementScope::Server | MeasurementScope::Session)
    {
        return None;
    }
    crate::family::settings::project(
        fields.namespace,
        fields.scope,
        fields.name,
        fields.current,
        fields.unit,
        fields.default,
    )
}

const MAX_POSTGRES_SETTINGS_READ: usize = 1_000;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PostgresSettingsAcquisition {
    Completed {
        context: Box<NativeReadContext>,
    },
    Unqualified {
        before: Option<Box<NativeReadContext>>,
        after: Option<Box<NativeReadContext>>,
        reason: PostgresSettingsAcquisitionGap,
    },
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PostgresSettingsAcquisitionGap {
    ContextUnavailable,
    SourceChanged,
    ReadFailed,
    SharingWithheld,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[engine_owners(fixed = ID)]
pub struct PostgresSettingsRead<Row> {
    pub settings_context: PostgresSettingsContext,
    pub observations: Vec<Row>,
    /// EOF of this source's selected settings roster, not a census of every PostgreSQL setting.
    pub population_complete: bool,
    pub acquisition: PostgresSettingsAcquisition,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model)]
pub enum PostgresSettingsAdviceLimit {
    MissingAcquisition,
    UnqualifiedAcquisition,
    RecoveryMaintenanceInactive,
    PartialPopulation,
    UnavailableValue,
    SessionValue,
    InvalidObservation,
}

/// A pure advice view, never native admission, a current action owner or a replacement for the raw observations.
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresConfigurationAdvice {
    pub settings: Vec<Setting>,
    pub limitations: Vec<PostgresSettingsAdviceLimit>,
}

pub struct RecordedConfiguration {
    pub settings: Vec<Setting>,
    pub coverage: RecordedConfigurationCoverage,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RecordedConfigurationCoverage {
    Complete,
    RecoveryLimited,
    Partial,
}

impl PostgresConfigurationAdvice {
    pub fn setting(&self, name: &str) -> Option<&Setting> {
        self.settings.iter().find(|setting| setting.name.eq_ignore_ascii_case(name))
    }
    pub fn is_complete(&self) -> bool {
        self.limitations.is_empty()
    }
}
impl<Row: PostgresSettingRow> PostgresSettingsRead<Row> {
    pub fn is_valid(&self) -> bool {
        let mut names = BTreeSet::new();
        self.settings_context.is_valid()
            && self.observations.len() <= MAX_POSTGRES_SETTINGS_READ
            && self.observations.iter().all(|observation| {
                let observation = observation.postgres_setting_fields();
                observation.valid
                    && observation.source == "pg_settings"
                    && observation.namespace == "pg_catalog.pg_settings"
                    && names.insert(observation.name)
            })
            && match &self.acquisition {
                PostgresSettingsAcquisition::Completed { context } => {
                    qualified_context(context) && context.database_writable.is_some()
                }
                PostgresSettingsAcquisition::Unqualified { before, after, .. } => [before, after]
                    .into_iter()
                    .flatten()
                    .all(|context| context.is_valid() && context.target.engine() == ID),
            }
    }

    pub fn configuration(&self, database: Option<&DatabaseIdentity>) -> PostgresConfigurationAdvice {
        let mut advice = PostgresConfigurationAdvice { settings: vec![], limitations: vec![] };
        if !self.is_valid() {
            advice.limitations.push(PostgresSettingsAdviceLimit::InvalidObservation);
            return advice;
        }
        if self.observations.is_empty() {
            advice.limitations.push(PostgresSettingsAdviceLimit::UnavailableValue);
        }
        let context = match &self.acquisition {
            PostgresSettingsAcquisition::Completed { context }
                if context.target.database() == database && database.is_some() =>
            {
                Some(context)
            }
            _ => {
                advice.limitations.push(PostgresSettingsAdviceLimit::UnqualifiedAcquisition);
                None
            }
        };
        let role = context.and_then(|context| context.database_writable);
        if !self.population_complete {
            advice.limitations.push(PostgresSettingsAdviceLimit::PartialPopulation);
        }
        for observation in &self.observations {
            let fields = observation.postgres_setting_fields();
            let issue = if fields.scope != MeasurementScope::Server {
                Some(PostgresSettingsAdviceLimit::SessionValue)
            } else if let Some(setting) = self.settings_context.project(observation) {
                if applies_to_role(fields.name, role) {
                    advice.settings.push(setting);
                    None
                } else {
                    Some(if role == Some(false) {
                        PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive
                    } else {
                        PostgresSettingsAdviceLimit::UnqualifiedAcquisition
                    })
                }
            } else {
                Some(PostgresSettingsAdviceLimit::UnavailableValue)
            };
            if let Some(issue) = issue
                && !advice.limitations.contains(&issue)
            {
                advice.limitations.push(issue);
            }
        }
        advice
    }

    /// Display the recorded server settings. Advice separately checks whether each applies to the captured role.
    pub fn recorded_configuration(&self, database: Option<&DatabaseIdentity>) -> RecordedConfiguration {
        let advice = self.configuration(database);
        let coverage = if advice.is_complete() {
            RecordedConfigurationCoverage::Complete
        } else if advice.limitations.contains(&PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive) {
            RecordedConfigurationCoverage::RecoveryLimited
        } else {
            RecordedConfigurationCoverage::Partial
        };
        let settings = self
            .observations
            .iter()
            .filter(|row| row.postgres_setting_fields().scope == MeasurementScope::Server)
            .filter_map(|row| self.settings_context.project(row))
            .collect();
        RecordedConfiguration { settings, coverage }
    }

    /// Sharing withholds the raw cohort and acquisition; it neither rewrites a native member nor grants a new one.
    pub fn withdraw_for_sharing(&mut self) {
        self.observations.clear();
        self.population_complete = false;
        self.acquisition = PostgresSettingsAcquisition::Unqualified {
            before: None,
            after: None,
            reason: PostgresSettingsAcquisitionGap::SharingWithheld,
        };
    }
}
fn qualified_context(context: &NativeReadContext) -> bool {
    context.has_qualified_local_owner()
        && context.target.database().is_some()
        && context.target.engine() == ID
        && matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
            if member.kind == SharedResourceKind::Instance)
}

/// Explain why a PostgreSQL settings cohort cannot authorize advice.
pub fn settings_problem(advice: &PostgresConfigurationAdvice) -> Option<String> {
    use PostgresSettingsAdviceLimit as Limit;
    if advice.limitations.contains(&Limit::RecoveryMaintenanceInactive) {
        Some(culprit_model::t!("engine.collected_analysis.recovery_settings"))
    } else if advice.limitations.iter().any(|issue| {
        matches!(issue, Limit::MissingAcquisition | Limit::UnqualifiedAcquisition | Limit::InvalidObservation)
    }) {
        Some(culprit_model::t!("evidence.postgres.settings_acquisition_unavailable"))
    } else if !advice.is_complete() {
        Some(culprit_model::t!("engine.collected_analysis.partial_settings"))
    } else {
        None
    }
}

#[cfg(test)]
mod problem_tests {
    use super::*;

    #[test]
    fn settings_problem_prioritizes_recovery_then_acquisition_then_partial() {
        let mut advice = PostgresConfigurationAdvice { settings: Vec::new(), limitations: Vec::new() };
        assert_eq!(settings_problem(&advice), None);

        advice.limitations = vec![PostgresSettingsAdviceLimit::UnavailableValue];
        assert_eq!(settings_problem(&advice), Some(culprit_model::t!("engine.collected_analysis.partial_settings")));

        advice.limitations = vec![PostgresSettingsAdviceLimit::UnqualifiedAcquisition];
        assert_eq!(
            settings_problem(&advice),
            Some(culprit_model::t!("evidence.postgres.settings_acquisition_unavailable"))
        );

        advice.limitations = vec![
            PostgresSettingsAdviceLimit::UnqualifiedAcquisition,
            PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive,
        ];
        assert_eq!(settings_problem(&advice), Some(culprit_model::t!("engine.collected_analysis.recovery_settings")));
    }
}

#[cfg(test)]
mod observations;
