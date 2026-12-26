//! The engines whose own checks need a saved read of the settings whole, and not only its rows.

use crate::facts::EngineFact;
use culprit_check_kit::own_settings::{KeepsSettings, SavedSettings};
use culprit_model::EngineId;
use culprit_protocol::settings::RecordedConfiguration;
use std::sync::LazyLock;

pub(crate) type KeepSettings =
    Box<dyn Fn(SavedSettings<'_>) -> Option<(RecordedConfiguration, EngineFact)> + Send + Sync>;

pub(crate) fn keeps_settings(engine: &EngineId) -> Option<&'static KeepSettings> {
    static ENGINES: LazyLock<Vec<(EngineId, KeepSettings)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(settings_reads, [EngineFact], keeper).into());
    ENGINES.iter().find(|(one, _)| one == engine).map(|(_, keep)| keep)
}

fn keeper<Own: KeepsSettings + 'static>(engine: EngineId, fact: fn(Own) -> EngineFact) -> (EngineId, KeepSettings) {
    (engine, Box::new(move |read| Own::keep(read).map(|(recorded, own)| (recorded, fact(own)))))
}
