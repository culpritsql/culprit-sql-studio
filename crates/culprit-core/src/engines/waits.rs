//! The engines that record something about waiting which no other engine does.

use crate::{SnapshotDraft, facts::EngineFact};
use culprit_check_kit::own_waits::{BesideWaits, OwnWaits, WaitAnswers};
use culprit_model::{EngineId, waits::ActivityHistory};
use std::sync::LazyLock;

type Answers = (EngineId, WaitAnswers<SnapshotDraft>);

/// `None` for a scan without such a record, and for an engine that keeps none.
pub(crate) fn activity<'a>(engine: &EngineId, scan: &'a SnapshotDraft) -> Option<&'a ActivityHistory> {
    (answers(engine)?.activity)(scan)
}

/// Nothing for an engine that records nothing of its own.
pub(crate) fn beside(engine: &EngineId, scan: &SnapshotDraft) -> BesideWaits {
    answers(engine).map(|own| (own.beside)(scan)).unwrap_or_default()
}

fn answers(engine: &EngineId) -> Option<&'static WaitAnswers<SnapshotDraft>> {
    static ENGINES: LazyLock<Vec<Answers>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(waits, [EngineFact], answers_of).into());
    ENGINES.iter().find(|(one, _)| one == engine).map(|(_, answers)| answers)
}

fn answers_of<Own: OwnWaits<SnapshotDraft>>(engine: EngineId, _: fn(Own) -> EngineFact) -> Answers {
    (engine, WaitAnswers::of::<Own>())
}
