use crate::sources;
use culprit_model::{Coverage, ErrorCode, MeasurementScope, SharedResourceKind};
use culprit_mssql_knowledge::memory_failures::NATIVE_ROWS;
use culprit_mssql_knowledge::scan::areas::memory_failures::{MAX_QUERIES, bounded_budget, budget, collect_from};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
mod tests;
