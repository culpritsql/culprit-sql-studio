use crate::read::ReadSession;
use crate::{
    read::{Parameter, ReadError},
    value::Rec,
};
use culprit_model::Coverage;
use culprit_mssql_knowledge::operations::reads::open_transactions::*;
use culprit_mssql_knowledge::operations::transactions::oldest_open_transaction;
use culprit_mssql_knowledge::scan::areas::open_transactions::{collect_with, record_application_result};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

mod native_tests;

pub(crate) mod tests;
