//! The Extended Events files that a person can supply.

use crate::{facts::MssqlFact, native_failures::extended_events::decode_supplied};
use culprit_model::native_failures::NativeFailureBatch;
use culprit_mssql_portable::plan::{EVENT_XEL, EVENT_XML, ExtendedEventsFormat, MssqlExtendedEventObservation};
use culprit_protocol::own_logs::{LogFormat, LogNames, OwnLogs};

#[cfg(test)]
mod tests;

impl<Request, Source, Row, Job: 'static> OwnLogs<Job> for MssqlFact<Request, Source, Row> {
    type Row = MssqlExtendedEventObservation;

    const FORMATS: &'static [LogFormat<Self::Row, Job>] = &[
        LogFormat {
            names: LogNames {
                format: "mssql-extended-events-xel",
                option: "mssql-xe-xel",
                extension: Some(EVENT_XEL.tag),
                source: "supplied-mssql-event-xel",
            },
            read: |log| decode_supplied(log, ExtendedEventsFormat::Xel),
        },
        LogFormat {
            names: LogNames {
                format: "mssql-extended-events-xml",
                option: "mssql-xe-xml",
                extension: Some(EVENT_XML.tag),
                source: "supplied-mssql-event-xml",
            },
            read: |log| decode_supplied(log, ExtendedEventsFormat::Xml),
        },
    ];

    fn of_supplied(failures: NativeFailureBatch<Self::Row>) -> Self {
        Self::ExtendedEvents(Box::new(failures))
    }
}
