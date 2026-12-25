//! The log formats of every engine, behind the types of its own facts.
//!
//! The generated list names the engines that read a supplied log. Core puts the records of a file into the engine's own
//! fact and checks it, and names none of them.
use crate::{JobExecutionIdentity, facts::EngineFact};
use culprit_model::{EngineId, native_failures::NativeFailureBatch};
use culprit_protocol::own_logs::{LogFormat, LogNames, LogRecords, OwnLogs, SuppliedLog};
use std::sync::LazyLock;

#[cfg(test)]
mod tests;

static INPUTS: LazyLock<Vec<LogInput>> = LazyLock::new(|| {
    let engines = culprit_knowledge_roster::each_engine!(failure_files, [EngineFact], inputs_of);
    engines.into_iter().flatten().collect()
});

/// Every format that an engine reads, in the order of the engines.
pub fn inputs() -> &'static [LogInput] {
    &INPUTS
}

/// The records of a file as one fact. `None` is a file whose records are no valid evidence.
pub type LogEvidence = LogRecords<Option<EngineFact>, JobExecutionIdentity>;

type Read = dyn Fn(&SuppliedLog<'_>, String, fn() -> String) -> LogEvidence + Send + Sync;

/// One format of one engine's log.
pub struct LogInput {
    pub engine: EngineId,
    pub names: LogNames,
    read: Box<Read>,
}

impl LogInput {
    /// `now` is asked once, when the engine has read the records.
    pub fn read(&self, log: &SuppliedLog<'_>, observed_from: String, now: fn() -> String) -> LogEvidence {
        (self.read)(log, observed_from, now)
    }
}

fn inputs_of<Own>(engine: EngineId, fact: fn(Own) -> EngineFact) -> Vec<LogInput>
where
    Own: OwnLogs<JobExecutionIdentity> + 'static,
{
    let input = |format: &'static LogFormat<Own::Row, JobExecutionIdentity>| LogInput {
        engine: engine.clone(),
        names: format.names,
        read: Box::new(move |log, observed_from, now| {
            (format.read)(log).map(|observations| {
                let fact = fact(Own::of_supplied(NativeFailureBatch {
                    source: format.names.source.into(),
                    observed_from,
                    observed_until: now(),
                    resource: None,
                    observations,
                }));
                fact.is_valid_native_failures_read().then_some(fact)
            })
        }),
    };
    Own::FORMATS.iter().map(input).collect()
}
