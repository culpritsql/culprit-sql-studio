pub(crate) use culprit_mssql_knowledge::activity::reads::held::page_targets::shared_tempdb::*;

use culprit_model::{ErrorCode, SharedResourceIdentity};
use culprit_mssql_knowledge::request_work::page_waits::PageWaitResolution;
use culprit_protocol::{CollectionStop, CollectionTarget, SourcePartition};

#[cfg(test)]
pub(super) mod tests;
