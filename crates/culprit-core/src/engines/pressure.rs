//! Recognize resource sampling clocks, queue observations and the resulting pressure signals.

#[cfg(engine_answers = "pressure")]
use crate::facts::EngineFact;
use crate::{Pressure, ResourceSample, SnapshotDraft};
#[cfg(engine_answers = "pressure")]
use culprit_check_kit::worker_queue::OwnPressure;
use culprit_check_kit::worker_queue::WorkerQueue;
use culprit_model::{EngineId, engine_access::EngineAccess, resources::Signal};
use std::sync::LazyLock;

struct PressureEngine {
    engine: EngineId,
    refresh: fn(&[ResourceSample], &str, Option<u32>, &mut Vec<Signal>),
    worker_queue: fn(&SnapshotDraft, EngineAccess) -> Option<WorkerQueue>,
}

impl PressureEngine {
    fn of(engine: &EngineId) -> Option<&'static Self> {
        static ENGINES: LazyLock<Vec<PressureEngine>> =
            LazyLock::new(|| culprit_knowledge_roster::each_engine!(pressure, [EngineFact], pressure_of).into());
        ENGINES.iter().find(|own| own.engine == *engine)
    }
}

#[cfg(engine_answers = "pressure")]
fn pressure_of<Own: OwnPressure>(engine: EngineId, _: fn(Own) -> EngineFact) -> PressureEngine {
    PressureEngine {
        engine,
        refresh: Own::refresh_resource_signals,
        worker_queue: |snapshot, access| {
            let pressure = &snapshot.pressure.as_ref()?.base;
            let applications = crate::analysis::support::app_queries_in(snapshot, access);
            Own::worker_queue(&snapshot.server, pressure, &snapshot.taken_at, applications)
        },
    }
}

/// Only an engine with a known sampling clock can grade a utilization series.
pub(crate) fn refresh_resource_signals(
    engine: &EngineId,
    samples: &[ResourceSample],
    taken_at: &str,
    minutes: Option<u32>,
    pressure: &mut Option<Pressure>,
) {
    culprit_model::record_native_lookup();
    let Some(own) = PressureEngine::of(engine) else { return };
    if samples.is_empty() && pressure.is_none() {
        return;
    }
    let pressure = pressure.get_or_insert_with(Pressure::default);
    (own.refresh)(samples, taken_at, minutes, &mut pressure.signals);
}

/// Native worker queue and source-qualified accumulated waits.
pub(crate) fn worker_queue(snapshot: &SnapshotDraft, access: EngineAccess) -> Option<WorkerQueue> {
    culprit_model::record_native_lookup();
    let own = PressureEngine::of(&access.resolved().id())?;
    (own.worker_queue)(snapshot, access)
}
