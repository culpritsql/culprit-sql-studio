//! The structured logs of a YugabyteDB node, which a person can supply and a collector can follow.

use crate::{
    evidence::YugabyteFact,
    family::server_log::{StructuredFormat, decode_supplied, follow},
};
use culprit_model::AdviceDisclosure;
use culprit_protocol::own_logs::{Follow, LogFormat, LogNames, OwnLogs};

const SOURCE: &str = "supplied-yugabyte-log";

impl<Read, Job> OwnLogs<Job> for YugabyteFact<Read>
where
    Self: 'static,
    Job: 'static,
{
    /// YSQL writes them as PostgreSQL 15 does.
    const FORMATS: &'static [LogFormat<Self, Job>] = &[
        LogFormat {
            names: LogNames { format: "yugabyte-json", option: "yugabyte-json", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, StructuredFormat::Json),
            follow: Some(Follow {
                next: |page| follow(page, StructuredFormat::Json, Self::LoggedFailure),
                began: |file| StructuredFormat::Json.began(file),
                end_of_record: |bytes, is_quoted| StructuredFormat::Json.end_of_record(bytes, is_quoted),
            }),
        },
        LogFormat {
            names: LogNames { format: "yugabyte-csv", option: "yugabyte-csv", extension: None, source: SOURCE },
            read: |log| decode_supplied(log, StructuredFormat::Csv),
            follow: Some(Follow {
                next: |page| follow(page, StructuredFormat::Csv, Self::LoggedFailure),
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
            failures.redact_for_sharing();
        }
        true
    }
}
