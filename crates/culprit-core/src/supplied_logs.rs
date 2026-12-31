//! The log formats of every engine, behind the types of its own facts.
//!
//! The generated list names the engines that read a log file. Core puts the records of a file into the engine's own fact,
//! and names none of them.
#[cfg(engine_answers = "failure_files")]
use crate::Observation;
use crate::{JobExecutionIdentity, facts::EngineFact, telemetry::TelemetryRecord};
#[cfg(engine_answers = "failure_files")]
use culprit_model::native_failures::{NativeFailureBatch, NativeFailureEvent};
use culprit_model::{EngineId, Result, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::own_logs::{EndOfRecord, LogNames, LogPage, LogRecords, SuppliedLog};
#[cfg(engine_answers = "failure_files")]
use culprit_protocol::own_logs::{LogFormat, OwnLogs, PageRows};
use std::sync::LazyLock;

#[cfg(test)]
mod tests;

static INPUTS: LazyLock<Vec<LogInput>> = LazyLock::new(|| {
    let engines: [Vec<LogInput>; _] = culprit_knowledge_roster::each_engine!(failure_files, [EngineFact], inputs_of);
    engines.into_iter().flatten().collect()
});

/// Every format that an engine reads, in the order of the engines.
pub fn inputs() -> &'static [LogInput] {
    &INPUTS
}

/// The records of a file as one fact. `None` is a file whose records are no valid evidence.
pub type LogEvidence = LogRecords<Option<EngineFact>, JobExecutionIdentity>;

type Read = dyn Fn(&SuppliedLog<'_>, String, fn() -> String) -> LogEvidence + Send + Sync;
type Next = dyn Fn(&LogPage<'_>, &str) -> Result<PageRecords> + Send + Sync;

/// One format of one engine's log.
pub struct LogInput {
    pub engine: EngineId,
    pub names: LogNames,
    logged_by: SharedResourceKind,
    read: Box<Read>,
    follow: Option<Follow>,
}

struct Follow {
    next: Box<Next>,
    began: fn(&[u8]) -> Option<&str>,
    end_of_record: EndOfRecord,
}

impl LogInput {
    /// `now` is asked once, when the engine has read the records.
    pub fn read(&self, log: &SuppliedLog<'_>, observed_from: String, now: fn() -> String) -> LogEvidence {
        (self.read)(log, observed_from, now)
    }
}

/// A format whose log a collector can read page by page while the server writes it.
#[derive(Clone, Copy)]
pub struct FollowedLog {
    input: &'static LogInput,
    follow: &'static Follow,
}

/// What a page holds as rows of a capture.
pub struct PageRecords {
    pub records: Vec<TelemetryRecord>,
    /// The bytes of the page that these records take.
    pub bytes: usize,
    pub left_out: culprit_model::coverage::UnreadFiles,
}

impl FollowedLog {
    pub fn all() -> impl Iterator<Item = Self> {
        inputs().iter().filter_map(|input| Some(Self { input, follow: input.follow.as_ref()? }))
    }

    pub fn engine(self) -> &'static EngineId {
        &self.input.engine
    }

    /// Whether this server writes such a log.
    pub fn is_written_by(self, server: &SharedResourceIdentity) -> bool {
        server.engine == self.input.engine && server.kind == self.input.logged_by
    }

    /// What the configuration of a collector calls the format.
    pub fn option(self) -> &'static str {
        self.input.names.option
    }

    /// `source` is the one that the rows name.
    pub fn read(self, page: &LogPage<'_>, source: &str) -> Result<PageRecords> {
        (self.follow.next)(page, source)
    }

    /// The time of the first record, as the file has it.
    pub fn began(self, file: &[u8]) -> Option<&str> {
        (self.follow.began)(file)
    }

    pub fn end_of_record(self) -> EndOfRecord {
        self.follow.end_of_record
    }
}

#[cfg(engine_answers = "failure_files")]
fn inputs_of<Own>(engine: EngineId, fact: fn(Own) -> EngineFact) -> Vec<LogInput>
where
    Own: OwnLogs<JobExecutionIdentity> + 'static,
{
    let input = |format: &'static LogFormat<Own, JobExecutionIdentity>| LogInput {
        engine: engine.clone(),
        names: format.names,
        logged_by: Own::Event::LOGGED_BY,
        read: Box::new(move |log, observed_from, now| {
            (format.read)(log).map(|observations| {
                let fact = fact(Own::of_batch(NativeFailureBatch {
                    source: format.names.source.into(),
                    observed_from,
                    observed_until: now(),
                    resource: None,
                    observations,
                }));
                fact.is_valid_native_failures_read().then_some(fact)
            })
        }),
        follow: format.follow.as_ref().map(|follow| Follow {
            began: follow.began,
            end_of_record: follow.end_of_record,
            next: Box::new(move |page, source| {
                let PageRows { rows, bytes, left_out } = (follow.next)(page)?;
                let record = |(key, own): (String, Own)| {
                    TelemetryRecord::Operational(Observation::engine_sample(source, key, fact(own)))
                };
                Ok(PageRecords { records: rows.into_iter().map(record).collect(), bytes, left_out })
            }),
        }),
    };
    Own::FORMATS.iter().map(input).collect()
}
