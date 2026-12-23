pub(crate) use culprit_mssql_knowledge::activity::reads::held::page_targets::writers::*;

use super::*;
use culprit_model::plan::digest;
use culprit_mssql_knowledge::request_work::page_waits::writers::{
    MAX_PAGE_WAIT_WRITER_CANDIDATES, NativeWriterObservation, PageWaitWriterRequest, WriterLookup,
};
#[cfg(test)]
pub(crate) mod sql;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
pub(crate) use tests::replies as test_replies;
