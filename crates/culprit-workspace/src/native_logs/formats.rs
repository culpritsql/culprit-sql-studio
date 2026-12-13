//! Operator-facing format names and file associations for the local log importers.
use culprit_core::NativeLogFormat;

#[derive(Clone, Copy)]
pub struct InputFormat {
    pub name: &'static str,
    pub format: NativeLogFormat,
    /// The engine this importer is registered for.
    pub engine: &'static culprit_model::EngineId,
    event_extension: Option<&'static str>,
    pub(super) project:
        fn(&mut culprit_core::facts::EngineFact, culprit_model::AdviceDisclosure) -> culprit_model::error::Result<()>,
}

pub const EVENT_XML: InputFormat = InputFormat {
    name: "mssql-xe-xml",
    format: NativeLogFormat::MssqlExtendedEventsXml,
    engine: &culprit_portable_roster::engine_ids::MSSQL,
    project: super::mssql::project,
    event_extension: Some("xml"),
};
pub const EVENT_XEL: InputFormat = InputFormat {
    name: "mssql-xe-xel",
    format: NativeLogFormat::MssqlExtendedEventsXel,
    engine: &culprit_portable_roster::engine_ids::MSSQL,
    project: super::mssql::project,
    event_extension: Some("xel"),
};

pub const INPUTS: &[InputFormat] = &[
    InputFormat {
        name: "json",
        format: NativeLogFormat::PostgresJson,
        engine: &culprit_portable_roster::engine_ids::POSTGRES,
        project: super::postgres::project,
        event_extension: None,
    },
    InputFormat {
        name: "csv13",
        format: NativeLogFormat::PostgresCsv13,
        engine: &culprit_portable_roster::engine_ids::POSTGRES,
        project: super::postgres::project,
        event_extension: None,
    },
    InputFormat {
        name: "csv",
        format: NativeLogFormat::PostgresCsv,
        engine: &culprit_portable_roster::engine_ids::POSTGRES,
        project: super::postgres::project,
        event_extension: None,
    },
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
