//! The settings that only one engine has: the reads that its own checks need whole, and the sources beside a server's.

use crate::{facts::EngineFact, telemetry::CollectionDescription};
#[cfg(engine_answers = "settings_reads")]
use culprit_check_kit::own_settings::KeepsSettings;
use culprit_check_kit::own_settings::SavedSettings;
use culprit_model::{EngineId, MeasurementScope, Result, locate_error};
#[cfg(engine_answers = "settings_sources")]
use culprit_protocol::own_settings_sources::OwnSettingsSources;
use culprit_protocol::{
    CollectionStop, CollectionSubject,
    settings::{RecordedConfiguration, SettingObservation},
};
use std::sync::LazyLock;

pub(crate) type KeepSettings =
    Box<dyn Fn(SavedSettings<'_>) -> Option<(RecordedConfiguration, EngineFact)> + Send + Sync>;

pub(crate) fn keeps_settings(engine: &EngineId) -> Option<&'static KeepSettings> {
    static ENGINES: LazyLock<Vec<(EngineId, KeepSettings)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(settings_reads, [EngineFact], keeper).into());
    ENGINES.iter().find(|(one, _)| one == engine).map(|(_, keep)| keep)
}

#[cfg(engine_answers = "settings_reads")]
fn keeper<Own: KeepsSettings + 'static>(engine: EngineId, fact: fn(Own) -> EngineFact) -> (EngineId, KeepSettings) {
    (engine, Box::new(move |read| Own::keep(read).map(|(recorded, own)| (recorded, fact(own)))))
}

/// An engine that reads settings from a source of their own. The generated list names them.
struct SettingsSources {
    engine: EngineId,
    claims: fn(&str) -> bool,
    permits: fn(&str, &CollectionSubject) -> bool,
    accepts: fn(&CollectionDescription, &SettingObservation) -> bool,
    admit: fn(&CollectionDescription, &[&SettingObservation], bool) -> Result<()>,
}

static SOURCES: LazyLock<Vec<SettingsSources>> =
    LazyLock::new(|| culprit_knowledge_roster::each_engine!(settings_sources, [EngineFact], sources_of).into());

#[cfg(engine_answers = "settings_sources")]
fn sources_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> SettingsSources
where
    Own: OwnSettingsSources<CollectionDescription>,
{
    SettingsSources {
        engine,
        claims: Own::claims_settings_source,
        permits: Own::permits_settings_source,
        accepts: Own::accepts_setting,
        admit: Own::admit_settings,
    }
}

impl SettingsSources {
    fn of(engine: &EngineId) -> Option<&'static Self> {
        SOURCES.iter().find(|own| own.engine == *engine)
    }
}

/// Whether a request to this engine may ask the source about the subject.
pub(crate) fn permits_source(engine: &EngineId, source: &str, subject: &CollectionSubject) -> bool {
    SettingsSources::of(engine).is_some_and(|own| (own.permits)(source, subject))
}

/// The same before the engine is known. A resource names its own.
pub(crate) fn permits_any_source(source: &str, subject: &CollectionSubject) -> bool {
    match subject {
        CollectionSubject::Shared { resource } => permits_source(&resource.engine, source, subject),
        _ => SOURCES.iter().any(|own| (own.permits)(source, subject)),
    }
}

/// Whether the capture may hold the setting. A setting of a server never names another engine's source or a pool.
pub(crate) fn accepts_setting(source: &CollectionDescription, row: &SettingObservation) -> bool {
    match SettingsSources::of(&source.target.engine()) {
        Some(own) => (own.accepts)(source, row),
        None => {
            row.is_valid()
                && row.scope != MeasurementScope::Pool
                && !SOURCES.iter().any(|own| (own.claims)(&row.source))
        }
    }
}

/// Checks the settings of a capture together. An error for an engine that reads them only from its servers.
pub(crate) fn admit_settings(
    source: &CollectionDescription,
    rows: &[&SettingObservation],
    complete: bool,
) -> Result<()> {
    match SettingsSources::of(&source.target.engine()) {
        Some(own) => (own.admit)(source, rows, complete),
        None => Err(locate_error!(CollectionStop::InvalidPage.error())),
    }
}
