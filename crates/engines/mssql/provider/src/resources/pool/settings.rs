pub(crate) use culprit_mssql_knowledge::resources::reads::history::pool::settings::*;

use crate::value::Rec;
use culprit_model::{Error, ErrorCode};
use culprit_mssql_knowledge::resources::pool::{pool_current_settings_query, settings::pool_settings_membership_error};
use culprit_protocol::CollectionSubject;
use culprit_protocol::{CollectionStop, SourceShutdown};
mod tests;
