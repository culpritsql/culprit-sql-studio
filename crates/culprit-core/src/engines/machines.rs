//! The engines that measure the machines below a server.

use crate::{WindowRecordedCapture, facts::EngineFact};
use culprit_check_kit::own_machines::OwnMachines;
use culprit_model::{EngineId, LocalizedText, i18n::Message};
use culprit_protocol::own_rows::Lends;
use std::sync::LazyLock;

type Answers = (EngineId, fn(&[&EngineFact]) -> Vec<Message>);

/// What each engine says about the machines in these captures, the earliest capture first.
pub(crate) fn over_time(recorded: &[WindowRecordedCapture]) -> Vec<LocalizedText> {
    said(engines(), recorded).into_iter().map(LocalizedText::new).collect()
}

fn said(engines: &[Answers], recorded: &[WindowRecordedCapture]) -> Vec<Message> {
    let facts_of = |engine: &EngineId| {
        let captures = recorded.iter().filter(|capture| capture.engine == *engine);
        captures.flat_map(|capture| &capture.facts).collect::<Vec<_>>()
    };
    engines.iter().flat_map(|(engine, over_time)| over_time(&facts_of(engine))).collect()
}

fn engines() -> &'static [Answers] {
    static ENGINES: LazyLock<Vec<Answers>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(machines, [EngineFact], answers_of).into());
    &ENGINES
}

fn answers_of<Own: OwnMachines>(engine: EngineId, _: fn(Own) -> EngineFact) -> Answers
where
    EngineFact: Lends<Own>,
{
    (engine, |facts| Own::over_time(&facts.iter().filter_map(|fact| fact.lend()).collect::<Vec<&Own>>()))
}

#[cfg(test)]
mod tests;
