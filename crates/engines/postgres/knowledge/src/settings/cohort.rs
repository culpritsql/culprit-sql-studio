//! PostgreSQL owns a settings cohort's version, point validity and advice.
use culprit_protocol::settings::{
    RecordedConfiguration, RecordedConfigurationCoverage, SettingNature, SettingObservation,
};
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

    pub fn project(&self, observation: &SettingObservation) -> Option<Setting> {
        self.is_valid().then(|| project(observation)).flatten()
    }
}

/// An inapplicable setting contributes no advice. An absent value or a session
/// override is a gap in the catalog, even on a standby.
pub fn catalog_advice_setting(
    row: &SettingObservation,
    database_writable: Option<bool>,
) -> Result<Option<Setting>, PostgresSettingsAdviceLimit> {
    match configuration_for_role(row, database_writable) {
        Ok(setting) => Ok(Some(setting)),
        Err(
            PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive
            | PostgresSettingsAdviceLimit::UnqualifiedAcquisition,
        ) => Ok(None),
        Err(issue) => Err(issue),
    }
}

/// The observed recovery role is independent of session write permission.
/// Keep a standby's raw facts without diagnosing primary-only maintenance there.
fn configuration_for_role(
    row: &SettingObservation,
    database_writable: Option<bool>,
) -> Result<Setting, PostgresSettingsAdviceLimit> {
    if row.scope != MeasurementScope::Server {
        return Err(PostgresSettingsAdviceLimit::SessionValue);
    }
    // An unavailable value is still a gap on a standby. Validate it before the role filter.
    let setting = project(row).ok_or(PostgresSettingsAdviceLimit::UnavailableValue)?;
    if applies_to_role(&row.name, database_writable) {
        Ok(setting)
    } else if database_writable == Some(false) {
        Err(PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive)
    } else {
        Err(PostgresSettingsAdviceLimit::UnqualifiedAcquisition)
    }
}

/// Project the observed native value independently of catalog completeness and action authority.
pub fn project(row: &SettingObservation) -> Option<Setting> {
    if !row.is_valid()
        || row.nature != SettingNature::Configuration
        || !matches!(row.scope, MeasurementScope::Server | MeasurementScope::Session)
    {
        return None;
    }
    crate::family::settings::project(
        &row.namespace,
        row.scope,
        &row.name,
        row.value_in_use.as_deref().or(row.value.as_deref()),
        row.unit.as_deref(),
        row.default_value.as_deref(),
    )
}

pub(crate) const MAX_POSTGRES_SETTINGS_READ: usize = 1_000;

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
pub struct PostgresSettingsRead {
    pub settings_context: PostgresSettingsContext,
    pub observations: Vec<SettingObservation>,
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

impl PostgresConfigurationAdvice {
    pub fn setting(&self, name: &str) -> Option<&Setting> {
        self.settings.iter().find(|setting| setting.name.eq_ignore_ascii_case(name))
    }
    pub fn is_complete(&self) -> bool {
        self.limitations.is_empty()
    }
}
impl PostgresSettingsRead {
    pub fn is_valid(&self) -> bool {
        let mut names = BTreeSet::new();
        self.settings_context.is_valid()
            && self.observations.len() <= MAX_POSTGRES_SETTINGS_READ
            && self.observations.iter().all(|observation| {
                observation.is_valid()
                    && observation.source == crate::family::settings::SOURCE
                    && observation.namespace == crate::family::settings::NAMESPACE
                    && names.insert(&observation.name)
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
            match configuration_for_role(observation, role) {
                Ok(setting) => advice.settings.push(setting),
                Err(issue) if !advice.limitations.contains(&issue) => advice.limitations.push(issue),
                Err(_) => {}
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
            .filter(|row| row.scope == MeasurementScope::Server)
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

    pub fn prepare_retained(
        version: String,
        observations: Vec<SettingObservation>,
        population_complete: bool,
        acquisition: NativeReadContext,
        database: Option<&DatabaseIdentity>,
    ) -> Option<(RecordedConfiguration, Self)> {
        let read = Self {
            settings_context: PostgresSettingsContext::new(version),
            observations,
            population_complete,
            acquisition: PostgresSettingsAcquisition::Completed { context: Box::new(acquisition) },
        };
        if !read.is_valid() {
            return None;
        }
        let recorded = read.recorded_configuration(database);
        Some((recorded, read))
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
