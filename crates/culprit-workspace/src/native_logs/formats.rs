//! Operator-facing format names and file associations for the local log importers.
use culprit_core::NativeLogFormat;

#[derive(Clone, Copy)]
pub struct InputFormat {
    pub name: &'static str,
    pub format: NativeLogFormat,
    event_extension: Option<&'static str>,
}

pub const EVENT_XML: InputFormat =
    InputFormat { name: "mssql-xe-xml", format: NativeLogFormat::MssqlExtendedEventsXml, event_extension: Some("xml") };
pub const EVENT_XEL: InputFormat =
    InputFormat { name: "mssql-xe-xel", format: NativeLogFormat::MssqlExtendedEventsXel, event_extension: Some("xel") };

pub const INPUTS: &[InputFormat] = &[
    InputFormat { name: "json", format: NativeLogFormat::PostgresJson, event_extension: None },
    InputFormat { name: "csv13", format: NativeLogFormat::PostgresCsv13, event_extension: None },
    InputFormat { name: "csv", format: NativeLogFormat::PostgresCsv, event_extension: None },
    EVENT_XEL,
    EVENT_XML,
];

pub fn event_extensions() -> impl Iterator<Item = &'static str> {
    INPUTS.iter().filter_map(|input| input.event_extension)
}

pub fn event_format(extension: &str) -> Option<NativeLogFormat> {
    INPUTS
        .iter()
        .find(|input| input.event_extension.is_some_and(|ext| ext.eq_ignore_ascii_case(extension)))
        .map(|input| input.format)
}
