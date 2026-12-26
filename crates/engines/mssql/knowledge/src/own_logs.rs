//! The Extended Events files that a person can supply.

use crate::{facts::MssqlFact, native_failures::extended_events::decode_supplied, redact::redact_extended_events};
use culprit_model::AdviceDisclosure;
use culprit_mssql_portable::plan::{EVENT_XEL, EVENT_XML, ExtendedEventsFormat};
use culprit_protocol::own_logs::{LogFormat, LogNames, OwnLogs};

#[cfg(test)]
mod tests;

impl<Request, Source, Row, Job> OwnLogs<Job> for MssqlFact<Request, Source, Row>
where
    Self: 'static,
    Job: 'static,
{
    const FORMATS: &'static [LogFormat<Self, Job>] = &[
        LogFormat {
            names: LogNames {
                format: "mssql-extended-events-xel",
                option: "mssql-xe-xel",
                extension: Some(EVENT_XEL.tag),
                source: "supplied-mssql-event-xel",
            },
            read: |log| decode_supplied(log, ExtendedEventsFormat::Xel),
            follow: None,
        },
        LogFormat {
            names: LogNames {
                format: "mssql-extended-events-xml",
                option: "mssql-xe-xml",
                extension: Some(EVENT_XML.tag),
                source: "supplied-mssql-event-xml",
            },
            read: |log| decode_supplied(log, ExtendedEventsFormat::Xml),
            follow: None,
        },
    ];

    fn share_log_file(&mut self, disclosure: AdviceDisclosure) -> bool {
        let Self::ExtendedEvents(failures) = self else { return false };
        if failures.resource.is_some() {
            return false;
        }
        if !disclosure.allows_original() {
            redact_extended_events(failures);
        }
        true
    }
}
