//! The driver owns the pinned native session and its observation metrics.
use crate::{
    conn::Pool,
    read::{NativeRead, ReadSession},
};
pub(crate) use culprit_mssql_knowledge::query_store::reads::reader::{Reader, ids_parameter};
use culprit_protocol::CollectionBudget;
use std::sync::Arc;

const SNAPSHOT_BYTES: u32 = 8 * 1024 * 1024;
const SNAPSHOT_TIMEOUT_MS: u32 = 120_000;
pub(crate) fn open(pool: Arc<Pool>) -> Reader<ReadSession> {
    let budget = CollectionBudget {
        page_bytes: SNAPSHOT_BYTES,
        total_timeout_ms: SNAPSHOT_TIMEOUT_MS,
        ..CollectionBudget::default()
    };
    Reader::new(ReadSession::new(pool, budget))
}
impl<R: NativeRead> NativeRead for Reader<R> {
    fn source_metrics(&self) -> Option<crate::SourceReadMetrics> {
        self.session().source_metrics()
    }
}

#[cfg(test)]
use crate::{
    read::{Parameter, ReadError, SqlServerSession, integer, invalid_data},
    value::Rec,
};
#[cfg(test)]
use culprit_model::{NativeIdentity, Result};
#[cfg(test)]
use culprit_mssql_knowledge::query_store::reads::{layout::NativeLayout, reader::COMPILATION_NATIVE_EDITIONS, runtime};
#[cfg(test)]
use culprit_protocol::{CollectionStop, SourceShutdown};
#[cfg(test)]
mod batch;
#[cfg(test)]
mod compilation_profile_tests;

#[cfg(test)]
mod interval_filter_tests;

#[cfg(test)]
mod native_compilation;

#[cfg(test)]
mod native_observed_populations;

#[cfg(test)]
mod native_page_server;

#[cfg(test)]
mod native_population_profile;

#[cfg(test)]
mod observed_tests;

#[cfg(test)]
mod replica_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod configured_log_rate_tests;
