use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
use crate::conn::Pool;
use crate::sources;
use culprit_model::Coverage;
use culprit_mssql_knowledge::scan::areas::request_memory::bounded_budget;
use culprit_mssql_knowledge::scan::areas::request_memory::{MAX_QUERIES, collect, collect_from};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use std::sync::Arc;
mod tests;
