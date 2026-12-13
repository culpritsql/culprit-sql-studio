//! Settle the two native version-store observations under one collection owner.
use crate::read::NativeRead;
#[cfg(test)]
use crate::read::ReadError;
use culprit_model::{Coverage, resources::Signal};
#[cfg(test)]
use culprit_model::{
    MeasurementScope,
    measurement::CounterUnit,
    native_counters::{CounterNature, NativeCounterSample},
};
use culprit_mssql_knowledge::{
    cleanup::capture::CleanupSample,
    operations::persistent_versions::{MssqlPersistentVersionStore, off_row_signal},
};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
#[cfg(test)]
pub(crate) mod persistent;
pub(crate) use culprit_mssql_knowledge::operations::reads::version_store::*;

pub(crate) struct StoreContext {
    pub tempdb_bytes: Option<f64>,
    pub persistent: Option<CleanupSample<MssqlPersistentVersionStore>>,
    adr_enabled: Option<bool>,
}
impl StoreContext {
    pub fn tempdb_cleanup_context(&self) -> Option<f64> {
        // ADR moves row versions into the database. Tempdb allocation cannot measure that transaction's context.
        self.tempdb_bytes.filter(|_| self.adr_enabled == Some(false))
    }

    pub fn persistent_signal(&self) -> Option<Signal> {
        off_row_signal(&self.persistent.as_ref()?.value)
    }
}
pub(crate) async fn application(
    pool: std::sync::Arc<crate::conn::Pool>,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
) -> StoreContext {
    let mut reader = crate::read::ReadSession::new(pool, CollectionBudget::default());
    application_with(&mut reader, coverage, &probe.grant_hint()).await
}

async fn application_with<R: NativeRead>(reader: &mut R, coverage: &mut Coverage, grant_hint: &str) -> StoreContext {
    let tempdb = read(reader).await;
    let observed_from = chrono::Utc::now().to_rfc3339();
    let persistent = if let Err(error) = &tempdb
        && crate::read::stops_remaining_reads(error)
    {
        Err(error.clone())
    } else {
        persistent::read(reader).await
    };
    let observed_until = chrono::Utc::now().to_rfc3339();
    let terminal_error = persistent.as_ref().err().filter(|error| crate::read::stops_remaining_reads(error));
    let (tempdb, persistent) = if reader.close().await == SourceShutdown::Unconfirmed {
        (Err(CollectionStop::CancellationUnconfirmed.error()), Err(CollectionStop::CancellationUnconfirmed.error()))
    } else if let Some(error) = terminal_error {
        (Err(error.clone()), Err(error.clone()))
    } else {
        (tempdb, persistent)
    };
    let permission = |error: culprit_model::Error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied { error.with_hint(grant_hint) } else { error }
    };
    let tempdb_bytes =
        coverage.read(&crate::sources::VERSION_STORE, tempdb.map_err(permission)).as_ref().and_then(bytes);
    let (persistent, adr_enabled) = match persistent {
        Ok(None) => {
            coverage.not_applicable(
                &crate::sources::PERSISTENT_VERSION_STORE,
                culprit_model::message!("provider.mssql.persistent_version_store.not_applicable"),
            );
            (None, Some(false))
        }
        result => {
            let sample = coverage.read(&crate::sources::PERSISTENT_VERSION_STORE, result.map_err(permission)).flatten();
            let adr_enabled = sample.as_ref().map(|_| true);
            let snapshot = sample.map(|sample| CleanupSample { observed_from, observed_until, value: sample });
            (snapshot, adr_enabled)
        }
    };
    StoreContext { tempdb_bytes, persistent, adr_enabled }
}

#[cfg(test)]
pub(crate) mod tests;
