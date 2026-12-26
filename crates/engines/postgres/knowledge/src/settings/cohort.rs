//! PostgreSQL owns a settings cohort's version, point validity and advice.
use culprit_protocol::settings::{
    RecordedConfiguration, RecordedConfigurationCoverage, SettingNature, SettingObservation,
};
use std::collections::BTreeSet;

use culprit_check_kit::own_settings::OwnSettings;
use culprit_model::{
    DatabaseIdentity, LocalizedText, MeasurementScope, Platform, SharedResourceKind,
    catalog::Setting,
    coverage::{SourceOutcome, source_gap},
    message,
    products::ProductDescriptor,
};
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

impl OwnSettings for PostgresSettingsFormat {
    fn project(self, row: &SettingObservation) -> Option<Setting> {
        project(row)
    }

    fn product_version(self, version: &str) -> Option<(&'static str, String)> {
        Some((culprit_postgres_portable::PRIMARY_PRODUCT.id, super::normalize_version(version)?))
    }

    fn product_label(self, product: &ProductDescriptor, version: &str) -> String {
        format!("{} {version}", product.label)
    }

    /// The settings are saved in this format on every service.
    fn platform(self) -> Option<Platform> {
        None
    }

    fn partition(self, read: &NativeReadContext) -> Option<&SourcePartition> {
        read.names_its_instance().then_some(&SourcePartition::Target)
    }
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
    // A report also shows what our own session or login chose. That is a state, and no configuration of the server.
    let is_ours = row.scope == MeasurementScope::Session && row.nature == SettingNature::State;
    let is_configured = matches!(row.scope, MeasurementScope::Server | MeasurementScope::Session)
        && row.nature == SettingNature::Configuration;
    if !row.is_valid() || !(is_ours || is_configured) {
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

    /// What the settings of a scan are good for. A scan without the read can't tell, and says so.
    pub fn advice(read: Option<&Self>, database: Option<&DatabaseIdentity>) -> PostgresConfigurationAdvice {
        read.map_or_else(
            || PostgresConfigurationAdvice {
                settings: vec![],
                limitations: vec![PostgresSettingsAdviceLimit::MissingAcquisition],
            },
            |read| read.configuration(database),
        )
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

    /// A shared copy shows every setting, without passwords.
    pub fn redact_for_sharing(&mut self) {
        for row in &mut self.observations {
            let values = [&mut row.value, &mut row.value_in_use, &mut row.value_for_secondary, &mut row.default_value];
            for value in values.into_iter().flatten() {
                *value = culprit_model::without_secrets(value).into_owned();
            }
        }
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

/// Why the settings check can't say that nothing is wrong: the settings weren't read in full, or one of the counters
/// that it judges them by wasn't.
pub fn settings_problem(advice: &PostgresConfigurationAdvice, sources: &[SourceOutcome]) -> Option<LocalizedText> {
    use PostgresSettingsAdviceLimit as Limit;
    if advice.limitations.contains(&Limit::RecoveryMaintenanceInactive) {
        Some(message!("engine.collected_analysis.recovery_settings").into())
    } else if advice.limitations.iter().any(|issue| {
        matches!(issue, Limit::MissingAcquisition | Limit::UnqualifiedAcquisition | Limit::InvalidObservation)
    }) {
        Some(message!("evidence.postgres.settings_acquisition_unavailable").into())
    } else if !advice.is_complete() {
        Some(message!("engine.collected_analysis.partial_settings").into())
    } else {
        source_gap(sources, crate::scan_sources::CONFIGURATION)
    }
}

#[cfg(test)]
mod problem_tests {
    use super::*;

    #[test]
    fn settings_problem_prioritizes_recovery_then_acquisition_then_partial() {
        let mut advice = PostgresConfigurationAdvice { settings: Vec::new(), limitations: Vec::new() };
        assert_eq!(settings_problem(&advice, &[]), None);

        // The settings check also judges by two counters. The connections in use aren't one of them.
        let unread = |source: &culprit_model::Source| {
            let mut coverage = culprit_model::Coverage::default();
            coverage.source_failed(source, &culprit_model::Error::invalid("Refused."));
            settings_problem(&advice, &coverage.outcomes()).map(|reason| reason.to_string())
        };
        assert_eq!(unread(&crate::scan_sources::WAL_BUFFERS).as_deref(), Some("Refused."));
        assert_eq!(unread(&crate::scan_sources::STATEMENT_RESET).as_deref(), Some("Refused."));
        assert_eq!(unread(&crate::scan_sources::CONNECTIONS), None);

        advice.limitations = vec![PostgresSettingsAdviceLimit::UnavailableValue];
        assert_eq!(settings_problem(&advice, &[]), Some(message!("engine.collected_analysis.partial_settings").into()));

        advice.limitations = vec![PostgresSettingsAdviceLimit::UnqualifiedAcquisition];
        assert_eq!(
            settings_problem(&advice, &[]),
            Some(message!("evidence.postgres.settings_acquisition_unavailable").into())
        );

        advice.limitations = vec![
            PostgresSettingsAdviceLimit::UnqualifiedAcquisition,
            PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive,
        ];
        assert_eq!(
            settings_problem(&advice, &[]),
            Some(message!("engine.collected_analysis.recovery_settings").into())
        );
    }
}

#[cfg(test)]
mod acquisition;
#[cfg(test)]
mod observations;
