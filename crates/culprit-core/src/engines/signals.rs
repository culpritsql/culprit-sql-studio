//! The engines that see troubles of their own in a request which a poll showed.

use crate::{
    facts::EngineFact,
    telemetry::{ActivityObservation, DiagnosticSignal, EngineSignal},
};
use culprit_check_kit::own_signals::SeesSignals;
use culprit_model::EngineId;
use std::sync::LazyLock;

type Seen = fn(&ActivityObservation) -> Vec<DiagnosticSignal>;

/// Nothing for an engine without signals of its own.
pub(crate) fn seen_in(engine: &EngineId, request: &ActivityObservation) -> Vec<DiagnosticSignal> {
    static ENGINES: LazyLock<Vec<(EngineId, Seen)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(request_signals, [EngineFact], seen_by).into());
    ENGINES.iter().find(|(one, _)| one == engine).map(|(_, seen)| seen(request)).unwrap_or_default()
}

fn seen_by<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> (EngineId, Seen)
where
    Own: SeesSignals<ActivityObservation>,
    EngineSignal: From<Own::Signal>,
{
    (engine, |request| Own::seen_in(request).into_iter().map(DiagnosticSignal::own).collect())
}
