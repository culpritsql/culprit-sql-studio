//! The structured logs of PostgreSQL, which a person can supply and a collector can follow.

use crate::{
    facts::PostgresFact,
    native_failures::{
        log::PostgresLogFailureObservation,
        structured_logs::{decode_page, decode_supplied},
    },
};
use culprit_model::Result;
use culprit_postgres_portable::capture::PostgresLogFormat;
use culprit_protocol::own_logs::{LogFormat, LogNames, LogPage, OwnLogs, PageRows};

#[cfg(test)]
mod tests;

const SOURCE: &str = "supplied-postgres-log";

impl<Observed, Focus, Actor, Original, Conflicts, Replay, Job> OwnLogs<Job>
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
where
    Self: 'static,
    Job: 'static,
{
    const FORMATS: &'static [LogFormat<Self, Job>] = &[
        LogFormat {
            names: LogNames { format: "postgres-json", option: "json", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, PostgresLogFormat::Json),
            follow: Some(|page| follow(page, PostgresLogFormat::Json, Self::PostgresLog)),
        },
        LogFormat {
            names: LogNames { format: "postgres-csv13", option: "csv13", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, PostgresLogFormat::Csv13),
            follow: Some(|page| follow(page, PostgresLogFormat::Csv13, Self::PostgresLog)),
        },
        LogFormat {
            names: LogNames { format: "postgres-csv", option: "csv", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, PostgresLogFormat::Csv),
            follow: Some(|page| follow(page, PostgresLogFormat::Csv, Self::PostgresLog)),
        },
    ];
}

/// The failures of a page, each under the key of its place in the page.
fn follow<Own>(
    page: &LogPage<'_>,
    format: PostgresLogFormat,
    fact: impl Fn(Box<PostgresLogFailureObservation>) -> Own,
) -> Result<PageRows<Own>> {
    let (rows, bytes) = decode_page(page, format)?;
    let keyed = |row: PostgresLogFailureObservation| Ok((row.key()?, fact(Box::new(row))));
    Ok(PageRows { rows: rows.into_iter().map(keyed).collect::<Result<_>>()?, bytes })
}
