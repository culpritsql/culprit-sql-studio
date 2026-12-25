//! The structured logs of PostgreSQL that a person can supply.

use crate::{
    facts::PostgresFact,
    native_failures::{log::PostgresLogFailureObservation, structured_logs::decode_supplied},
};
use culprit_model::native_failures::NativeFailureBatch;
use culprit_postgres_portable::capture::PostgresLogFormat;
use culprit_protocol::own_logs::{LogFormat, LogNames, OwnLogs};

#[cfg(test)]
mod tests;

const SOURCE: &str = "supplied-postgres-log";

impl<Observed, Focus, Actor, Original, Conflicts, Replay, Job: 'static> OwnLogs<Job>
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
{
    type Row = PostgresLogFailureObservation;

    const FORMATS: &'static [LogFormat<Self::Row, Job>] = &[
        LogFormat {
            names: LogNames { format: "postgres-json", option: "json", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, PostgresLogFormat::Json),
        },
        LogFormat {
            names: LogNames { format: "postgres-csv13", option: "csv13", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, PostgresLogFormat::Csv13),
        },
        LogFormat {
            names: LogNames { format: "postgres-csv", option: "csv", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, PostgresLogFormat::Csv),
        },
    ];

    fn of_supplied(failures: NativeFailureBatch<Self::Row>) -> Self {
        Self::LogFailures(Box::new(failures))
    }
}
