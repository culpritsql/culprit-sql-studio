//! The engines that see troubles of their own in a request which a poll or a live view showed.

#[cfg(engine_answers = "request_signals")]
use crate::facts::EngineFact;
use crate::telemetry::{ActivityObservation, EngineSignal};
#[cfg(engine_answers = "request_signals")]
use culprit_check_kit::own_signals::SeesSignals;
use culprit_model::{ActivityScopeBasis, EngineId};
use std::sync::LazyLock;

type Seen = fn(&ActivityObservation) -> Vec<EngineSignal>;

/// Whether an incident here can be about this session. The poll of another database opens the ones about its own requests.
pub(crate) fn is_of_here(row: &ActivityObservation) -> bool {
    !matches!(row.scope, ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference)
}

/// Nothing for an engine without signals of its own, or if no incident here can be about this session.
pub(crate) fn seen_in(engine: &EngineId, request: &ActivityObservation) -> Vec<EngineSignal> {
    if request.key.request.is_none() || !is_of_here(request) {
        return Vec::new();
    }
    static ENGINES: LazyLock<Vec<(EngineId, Seen)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(request_signals, [EngineFact], seen_by).into());
    ENGINES.iter().find(|(one, _)| one == engine).map(|(_, seen)| seen(request)).unwrap_or_default()
}

#[cfg(engine_answers = "request_signals")]
fn seen_by<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> (EngineId, Seen)
where
    Own: SeesSignals<ActivityObservation>,
    EngineSignal: From<Own::Signal>,
{
    (engine, |request| Own::seen_in(request).into_iter().map(EngineSignal::from).collect())
}
