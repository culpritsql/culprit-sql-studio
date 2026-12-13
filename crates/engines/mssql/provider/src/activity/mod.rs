//! Open a held activity transport. Knowledge owns projections, observations and statement identity.
use crate::{conn::Pool, read::ReadSession};
use culprit_model::Result;
pub(crate) use culprit_mssql_knowledge::activity::reads::held::*;
use std::sync::Arc;
pub(crate) type ActivityReader<R = ReadSession> = culprit_mssql_knowledge::activity::reads::held::ActivityReader<R>;
pub type ActivityApproval =
    culprit_mssql_knowledge::activity::profile::ActivityReadApproval<culprit_read::NativeProfileGuard>;
pub(crate) mod census;

pub(crate) fn open_collection(
    pool: Arc<Pool>,
    options: ReadOptions,
    host: String,
    port: u16,
) -> Result<ActivityReader> {
    let io = ReadSession::collection(pool, options.budget.clone())?;
    Ok(ActivityReader::new(io, options, host, port))
}
pub(crate) fn open_profiled_collection(
    pool: Arc<Pool>,
    options: ReadOptions,
    host: String,
    port: u16,
    profile: culprit_read::NativeProfileGuard,
) -> Result<ActivityReader> {
    let io = ReadSession::collection(pool, options.budget.clone())?.with_profile(profile);
    Ok(ActivityReader::new(io, options, host, port))
}
pub(crate) fn open(pool: Arc<Pool>, options: ReadOptions, host: String, port: u16) -> Result<ActivityReader> {
    options.budget.validate()?;
    let io = ReadSession::new(pool, options.budget.clone());
    Ok(ActivityReader::new(io, options, host, port))
}

#[cfg(test)]
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
#[cfg(test)]
use culprit_mssql_knowledge::activity::MssqlActivityPoint;
#[cfg(test)]
use culprit_protocol::activity::{ActivityDetailStatus, ActivityIndex as NativeActivityIndex};
#[cfg(test)]
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
#[cfg(test)]
use std::collections::BTreeSet;

#[cfg(test)]
use crate::read::{NativeRead, Parameter, ReadError, invalid_data};
#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::{Error, ErrorCode};
#[cfg(test)]
use culprit_protocol::activity::ActivityWaitOwner;

#[cfg(test)]
pub(crate) mod blocking;
#[cfg(test)]
pub(crate) mod compiler_admission;
#[cfg(test)]
pub(crate) mod current_execution_profile;
#[cfg(test)]
pub(crate) mod current_request_work;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod database_context;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod memory;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod page_targets;
#[cfg(test)]
pub(crate) mod readable_secondary_recovery;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod tempdb;
#[cfg(test)]
pub(crate) mod worker_starvation;

#[cfg(feature = "native-test-support")]
pub(crate) mod mars_census_fixture;

#[cfg(test)]
use crate::read::text;

#[cfg(test)]
use culprit_model::plan::digest;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod fixture_metadata;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod native_tests;
