//! The engines that measure the machines below a server.

#[cfg(engine_answers = "machines")]
use crate::Observation;
use crate::{WindowRecordedCapture, evidence::NativeProjection, facts::EngineFact, telemetry::CollectionDescription};
use culprit_check_kit::own_machines::HadLeft;
#[cfg(engine_answers = "machines")]
use culprit_check_kit::own_machines::OwnMachines;
use culprit_checks::case::machines::{ReadAt, nearest};
#[cfg(engine_answers = "machines")]
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{EngineId, LocalizedText, Result, error::ReadInterval, i18n::Message};
#[cfg(engine_answers = "machines")]
use culprit_protocol::{own_rows::Lends, saved_scan::SavedCapture};
use std::sync::LazyLock;

/// What one engine answers.
#[derive(Clone)]
pub(crate) struct Machines {
    engine: EngineId,
    source: &'static str,
    over_time: fn(&[&EngineFact]) -> Vec<Message>,
    pub had_left: fn(&NativeProjection<'_>) -> Result<Option<HadLeft>>,
}

impl Machines {
    /// `None` for an engine that doesn't measure them.
    pub fn of(engine: &EngineId) -> Option<&'static Self> {
        engines().iter().find(|machines| machines.engine == *engine)
    }

    fn were_asked_for(&self, source: &CollectionDescription) -> bool {
        let snapshot = source.observation.snapshot();
        snapshot.is_some_and(|snapshot| snapshot.sources.iter().any(|read| read.source == self.source))
    }

    fn nearest<'a, Read>(
        &self,
        opened: &CollectionDescription,
        reads: impl IntoIterator<Item = (Read, &'a CollectionDescription)>,
    ) -> Option<Read> {
        let its_own = reads.into_iter().filter(|(_, read)| read.target == opened.target && self.were_asked_for(read));
        nearest(read_at(opened)?, its_own.filter_map(|(read, source)| Some((read, read_at(source)?))))
    }
}

pub(crate) fn read_at(source: &CollectionDescription) -> Option<ReadAt<'_>> {
    source.observation.envelope().snapshot_or_activity_bounds()
}

/// When this was read, the way an incident remembers it. `None` for a capture that didn't ask for the machines.
pub fn machines_read_at(source: &CollectionDescription) -> Option<ReadInterval> {
    let (from, until) = read_at(source).filter(|_| asks_for_machines(source))?;
    Some(ReadInterval { from: from.into(), until: until.into() })
}

/// Whether this capture asked what the machines below its server had left.
pub fn asks_for_machines(source: &CollectionDescription) -> bool {
    Machines::of(&source.target.engine()).is_some_and(|machines| machines.were_asked_for(source))
}

/// Which of these captures says best what the machines had left when an incident began. `opened` is the capture that opened
/// it. The collector and the analysis both choose by this.
pub fn nearest_to_machines<'a, Read>(
    opened: &CollectionDescription,
    reads: impl IntoIterator<Item = (Read, &'a CollectionDescription)>,
) -> Option<Read> {
    Machines::of(&opened.target.engine())?.nearest(opened, reads)
}

/// What each engine says about the machines in these captures, the earliest capture first.
pub(crate) fn over_time(recorded: &[WindowRecordedCapture]) -> Vec<LocalizedText> {
    said(engines(), recorded).into_iter().map(LocalizedText::new).collect()
}

fn said(engines: &[Machines], recorded: &[WindowRecordedCapture]) -> Vec<Message> {
    let facts_of = |engine: &EngineId| {
        let captures = recorded.iter().filter(|capture| capture.engine == *engine);
        captures.flat_map(|capture| &capture.facts).collect::<Vec<_>>()
    };
    engines.iter().flat_map(|machines| (machines.over_time)(&facts_of(&machines.engine))).collect()
}

fn engines() -> &'static [Machines] {
    static ENGINES: LazyLock<Vec<Machines>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(machines, [EngineFact], answers_of).into());
    &ENGINES
}

#[cfg(engine_answers = "machines")]
fn answers_of<Own: OwnMachines>(engine: EngineId, _: fn(Own) -> EngineFact) -> Machines
where
    EngineFact: Lends<Own>,
{
    Machines {
        engine,
        source: Own::SOURCE,
        over_time: |facts| Own::over_time(&facts.iter().filter_map(|fact| fact.lend()).collect::<Vec<&Own>>()),
        had_left: |original| {
            Own::had_left(&SavedCapture::<Own, _, _> {
                identity: &original.original().capture,
                source: original.source(),
                scope: original.source().recorded_scope().and_then(|scope| scope.lend()),
                settings: &[],
                statements: None,
                before: None,
                rows: CapturedRows::<Observation>::verified_points(original)?,
                complete: original.is_read_complete(),
            })
        },
    }
}

#[cfg(test)]
mod tests;
