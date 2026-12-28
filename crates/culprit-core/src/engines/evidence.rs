//! What each engine says about the evidence of a scan: what it declares, and what its own facts add.

use crate::SnapshotDraft;
#[cfg(engine_answers = "gaps")]
use crate::facts::EngineFact;
#[cfg(engine_answers = "gaps")]
use culprit_check_kit::own_gaps::OwnGaps;
use culprit_check_kit::own_gaps::{EngineEvidence, GapAnswers};
use culprit_model::{Engine, EngineId};
use std::sync::LazyLock;

type Answers = (EngineId, GapAnswers<SnapshotDraft>);

pub(crate) fn evidence_of(engine: Engine) -> EngineEvidence<SnapshotDraft> {
    static ENGINES: LazyLock<Vec<Answers>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(gaps, [EngineFact], answers_of).into());
    let id = engine.id();
    let own = ENGINES.iter().find(|(one, _)| *one == id).map(|(_, answers)| *answers);
    EngineEvidence { policy: crate::own_policies(&id).evidence, own }
}

#[cfg(engine_answers = "gaps")]
fn answers_of<Own: OwnGaps<SnapshotDraft>>(engine: EngineId, _: fn(Own) -> EngineFact) -> Answers {
    (engine, GapAnswers::of::<Own>())
}

#[cfg(test)]
mod tests;
