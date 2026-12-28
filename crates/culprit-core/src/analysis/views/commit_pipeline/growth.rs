//! How much the log grew around the wait, for an engine that measures it. The engine names the captures that say so, and
//! compares them.

use super::NativeProjection;
use crate::{Observation, telemetry::ActivityFrameEvidence};
#[cfg(engine_answers = "log_growth")]
use crate::{facts::EngineFact, telemetry::NativeDataset};
#[cfg(engine_answers = "log_growth")]
use culprit_check_kit::own_commits::{LogSizeRead, OwnLogGrowth};
use culprit_model::{EngineId, Result};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext, reports::commit_pipeline::CommitPipelineIncrease};
#[cfg(engine_answers = "log_growth")]
use culprit_protocol::{
    own_rows::Lends,
    saved_report::{LentRow, SavedRead},
};
use std::sync::LazyLock;

/// A capture whose place and time the report has compared with the request.
#[cfg_attr(not(engine_answers = "log_growth"), expect(dead_code, reason = "No selected engine measures log growth."))]
pub(super) struct Compared<'a> {
    pub original: &'a NativeProjection<'a>,
    pub context: NativeReadContext,
    pub rows: &'a [(DiagnosticEvidenceRef, &'a Observation)],
}

type Measure = fn(&ActivityFrameEvidence<'_>, &[Compared<'_>]) -> Result<Vec<CommitPipelineIncrease>>;

/// No increase for an engine that doesn't measure its log.
pub(super) fn measure(
    engine: &EngineId,
    frame: &ActivityFrameEvidence<'_>,
    captures: &[Compared<'_>],
) -> Result<Vec<CommitPipelineIncrease>> {
    static ENGINES: LazyLock<Vec<(EngineId, Measure)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(log_growth, [EngineFact], measured_by).into());
    let Some((_, measure)) = ENGINES.iter().find(|(own, _)| own == engine) else { return Ok(Vec::new()) };
    measure(frame, captures)
}

#[cfg(engine_answers = "log_growth")]
fn measured_by<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> (EngineId, Measure)
where
    Own: OwnLogGrowth,
    EngineFact: Lends<Own>,
    NativeDataset: From<Own::Dataset>,
{
    (engine, |frame, captures| {
        let sizes =
            captures.iter().filter_map(|capture| size::<Own>(capture).transpose()).collect::<Result<Vec<_>>>()?;
        Own::log_growth(frame, &sizes)
    })
}

/// `None` for a capture that says nothing about the size of the log.
#[cfg(engine_answers = "log_growth")]
fn size<'a, Own>(capture: &'a Compared<'a>) -> Result<Option<LogSizeRead<'a, Own>>>
where
    Own: OwnLogGrowth,
    EngineFact: Lends<Own>,
    NativeDataset: From<Own::Dataset>,
{
    let Compared { original, context, rows } = capture;
    let source = original.source();
    let dataset = source.observation.snapshot().map(|header| header.dataset);
    let Some(sizes) = Own::LOG_SIZES.iter().find(|own| Some(own.dataset.map_native(NativeDataset::from)) == dataset)
    else {
        return Ok(None);
    };
    let lent = rows.iter().map(|(_, row)| LentRow::stored(*row, row.body.engine_fact()));
    let read = SavedRead::lend_plain(
        source,
        original.original(),
        source.recorded_scope(),
        lent,
        original.is_read_complete(),
        sizes.only,
    )?;
    let read = read.narrow(|fact| fact.lend(), sizes.dataset)?;
    Ok(Some(LogSizeRead { read, context, receipts: rows.iter().map(|(receipt, _)| receipt).collect() }))
}
