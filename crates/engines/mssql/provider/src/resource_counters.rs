use crate::sources;
use culprit_model::{Coverage, ErrorCode};
use culprit_mssql_knowledge::resources::instance::INSTANCE_RESOURCES_SOURCE;
use culprit_mssql_knowledge::scan::areas::resource_counters::{
    MAX_ROWS_PER_SOURCE, STATEMENT_TIMEOUT_MS, SharedResourceRead, TOTAL_TIMEOUT_MS, budget, collect_from,
};
use culprit_protocol::{CollectionStop, ObservationReadContext, SourceShutdown};
mod tests;
