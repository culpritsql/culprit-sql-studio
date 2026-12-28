//! The engines that record something about waiting which no other engine does.

#[cfg(engine_answers = "waits")]
use crate::facts::EngineFact;
use crate::{EngineReport, SnapshotDraft};
#[cfg(engine_answers = "waits")]
use culprit_check_kit::own_waits::OwnWaits;
use culprit_check_kit::own_waits::{BesideWaits, WaitAnswers, WaitReportContext};
use culprit_model::{EngineId, Result, waits::ActivityHistory};
use serde_json::Value;
use std::sync::LazyLock;

type Answers = (EngineId, WaitAnswers<SnapshotDraft, EngineReport>);
pub type BesideWaitReports = (&'static [&'static str], Vec<(&'static str, Value)>);

/// `None` for a scan without such a record, and for an engine that keeps none.
pub(crate) fn activity<'a>(engine: &EngineId, scan: &'a SnapshotDraft) -> Option<&'a ActivityHistory> {
    (answers(engine)?.activity)(scan)
}

/// Nothing for an engine that records nothing of its own.
pub(crate) fn beside(engine: &EngineId, scan: &SnapshotDraft) -> BesideWaits {
    answers(engine).map(|own| (own.beside)(scan)).unwrap_or_default()
}

/// Retained wait drill-down reports and the section IDs re-explained here.
pub(crate) fn beside_reports(
    engine: &EngineId,
    scan: &SnapshotDraft,
    context: &WaitReportContext<'_, EngineReport>,
) -> Result<BesideWaitReports> {
    let Some(own) = answers(engine) else {
        return Ok((&[], Vec::new()));
    };
    Ok((own.reexplained_reports, (own.beside_reports)(scan, context)?))
}

fn answers(engine: &EngineId) -> Option<&'static WaitAnswers<SnapshotDraft, EngineReport>> {
    static ENGINES: LazyLock<Vec<Answers>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(waits, [EngineFact], answers_of).into());
    ENGINES.iter().find(|(one, _)| one == engine).map(|(_, answers)| answers)
}

#[cfg(engine_answers = "waits")]
fn answers_of<Own: OwnWaits<SnapshotDraft, EngineReport>>(engine: EngineId, _: fn(Own) -> EngineFact) -> Answers {
    (engine, WaitAnswers::of::<Own>())
}
