//! The structured logs of PostgreSQL, which a person can supply and a collector can follow.

use crate::{
    facts::PostgresFact,
    family::server_log::{StructuredFormat, decode_supplied, follow},
    redact::redact_log_failures,
};
use culprit_model::AdviceDisclosure;
use culprit_protocol::own_logs::{Follow, LogFormat, LogNames, OwnLogs};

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
            read: |log| decode_supplied(log, StructuredFormat::Json),
            follow: Some(Follow {
                next: |page| follow(page, StructuredFormat::Json, Self::PostgresLog),
                began: |file| StructuredFormat::Json.began(file),
                end_of_record: |bytes, is_quoted| StructuredFormat::Json.end_of_record(bytes, is_quoted),
            }),
        },
        LogFormat {
            names: LogNames { format: "postgres-csv13", option: "csv13", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, StructuredFormat::Csv13),
            follow: Some(Follow {
                next: |page| follow(page, StructuredFormat::Csv13, Self::PostgresLog),
                began: |file| StructuredFormat::Csv13.began(file),
                end_of_record: |bytes, is_quoted| StructuredFormat::Csv13.end_of_record(bytes, is_quoted),
            }),
        },
        LogFormat {
            names: LogNames { format: "postgres-csv", option: "csv", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, StructuredFormat::Csv),
            follow: Some(Follow {
                next: |page| follow(page, StructuredFormat::Csv, Self::PostgresLog),
                began: |file| StructuredFormat::Csv.began(file),
                end_of_record: |bytes, is_quoted| StructuredFormat::Csv.end_of_record(bytes, is_quoted),
            }),
        },
    ];

    fn share_log_file(&mut self, disclosure: AdviceDisclosure) -> bool {
        let Self::LogFailures(failures) = self else { return false };
        if failures.resource.is_some() {
            return false;
        }
        if !disclosure.allows_original() {
            redact_log_failures(failures);
        }
        true
    }
}
