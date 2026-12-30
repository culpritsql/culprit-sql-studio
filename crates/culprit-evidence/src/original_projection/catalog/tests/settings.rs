//! The native decoder is only asked about observations whose scope supports the requested use.
use super::*;
use crate::original_projection::settings::projection::{SettingSource, SettingUse, project};
use culprit_model::{MeasurementScope, catalog::Setting, derived_diagnosis::DerivedContextIssue as Issue};
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};

impl SettingSource for Read<'_> {
    fn has_settings_acquisition(&self) -> bool {
        self.header.dataset == Dataset::Settings && self.acquired.is_some()
    }

    fn project_setting(&self, value: &SettingObservation, _: SettingUse) -> Result<Option<Setting>, Issue> {
        let measured = value.value.as_ref().or(value.value_in_use.as_ref()).or(value.value_for_secondary.as_ref());
        Ok(Some(Setting {
            name: value.name.clone(),
            value: measured.ok_or(Issue::PartialCatalog)?.clone(),
            default_value: value.default_value.clone(),
            scope: format!("{:?}", value.scope),
        }))
    }
}

fn observation(scope: MeasurementScope) -> SettingObservation {
    SettingObservation {
        source: "settings".into(),
        namespace: "configuration".into(),
        name: "parallelism".into(),
        scope,
        nature: SettingNature::Configuration,
        value: Some("4".into()),
        value_in_use: None,
        value_for_secondary: None,
        unit: None,
        native_context: None,
        native_source: None,
        pending_restart: None,
        native_is_default: None,
        default_value: None,
        default_source: SettingDefaultSource::Unknown,
    }
}

#[test]
fn a_session_value_can_record_a_change_but_cannot_justify_server_advice() {
    use MeasurementScope::{Database, Server, Session, Unknown};
    use SettingUse::{Advice, History};
    let read = context(1, 2);
    let source = Read::of(Dataset::Settings, &read);
    let assess = |scope, purpose| project(&source, &observation(scope), &read.target.engine(), purpose);
    assert_eq!(assess(Session, Advice), Err(Issue::PartialCatalog));
    assert_eq!(assess(Session, History).unwrap().unwrap().value, "4");
    for purpose in [History, Advice] {
        assert_eq!(assess(Unknown, purpose), Err(Issue::PartialCatalog));
        for scope in [Database, Server] {
            assert_eq!(assess(scope, purpose).unwrap().unwrap().value, "4");
        }
    }
}

#[test]
fn a_named_server_setting_still_needs_its_physical_owner_and_a_known_nature() {
    let read = context(1, 2);
    let source = Read::of(Dataset::Settings, &read).database_wide();
    let mut value = observation(MeasurementScope::Server);
    let assess = |source: &Read<'_>, value: &SettingObservation| {
        project(source, value, &read.target.engine(), SettingUse::Advice)
    };
    assert!(assess(&source, &value).unwrap().is_some());
    value.nature = SettingNature::Unknown;
    assert_eq!(assess(&source, &value), Err(Issue::PartialCatalog));
    value.nature = SettingNature::Configuration;
    assert_eq!(assess(&source.without_owner(), &value), Err(Issue::UnqualifiedCatalogScope));
}

/// What a server is set to belongs to its process. The next answer can come from another one, and only its start tells.
#[test]
fn a_copy_that_hides_its_start_counts_for_the_settings_of_its_database_and_not_for_those_of_its_server() {
    let mut read = context(1, 2);
    let CollectionTarget::Database(database) = &mut read.target else { unreachable!() };
    database.incarnation = Some("one".into());
    let SourcePartition::InstanceLocal { epoch, .. } = &mut read.partition else { unreachable!() };
    *epoch = None;
    let source = Read::of(Dataset::Settings, &read);
    for purpose in [SettingUse::History, SettingUse::Advice] {
        let assess = |scope| project(&source, &observation(scope), &read.target.engine(), purpose);
        assert_eq!(assess(MeasurementScope::Database).unwrap().unwrap().value, "4");
        assert_eq!(assess(MeasurementScope::Server), Err(Issue::UnqualifiedCatalogScope));
    }
}

#[test]
fn history_skips_only_options_with_no_configured_running_or_secondary_value() {
    use SettingUse::{Advice, History};
    let read = context(1, 2);
    let source = Read::of(Dataset::Settings, &read);
    let assess = |value: &SettingObservation, purpose| project(&source, value, &read.target.engine(), purpose);
    let mut value = observation(MeasurementScope::Database);
    assert_eq!(assess(&value, History).unwrap().unwrap().value, "4");
    value.value_in_use = value.value.take();
    assert_eq!(assess(&value, History).unwrap().unwrap().value, "4");
    value.value_for_secondary = value.value_in_use.take();
    assert_eq!(assess(&value, History).unwrap().unwrap().value, "4");
    value.value_for_secondary = None;
    assert_eq!(assess(&value, History), Ok(None));
    assert_eq!(assess(&value, Advice), Err(Issue::PartialCatalog));
}
