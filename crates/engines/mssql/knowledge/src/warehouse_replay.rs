//! Native datasets and evidence eligibility for warehouse replay.
use culprit_protocol::OperationalWindowRead;

impl crate::dataset::MssqlDataset {
    pub fn warehouse_operational_read(self) -> Option<OperationalWindowRead> {
        match self {
            Self::CurrentRequestMemory => Some(OperationalWindowRead::RequestGrants),
            Self::CachedRuntime => Some(OperationalWindowRead::CompletedSpills),
            _ => None,
        }
    }

    pub fn warehouse_spill_definitions(self) -> bool {
        matches!(self, Self::CachedDefinitions)
    }
}

/// A definition capture must be independent of the runtime capture and advertise a supported source.
pub fn spill_definition_candidate(
    distinct_capture: bool,
    has_definitions: bool,
    supported_source: impl FnOnce() -> bool,
) -> bool {
    distinct_capture && has_definitions && supported_source()
}

pub fn table_catalog_includes_index(indexed_view: bool) -> bool {
    !indexed_view
}
