//! Settle the oldest holder on its measured time bounds before application projection.
use crate::session::SqlServerSession;

use crate::cleanup::capture::CleanupSample;
use crate::operations::reads::open_transactions::*;
use crate::operations::transactions::{MssqlCleanupHorizon, oldest_open_transaction};
use culprit_model::resources::OpenTransaction;
use culprit_model::{Coverage, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
    version_store_bytes: Option<f64>,
) -> TransactionContext {
    let mut reader = sessions.open(CollectionBudget::default());
    collect_with(&mut reader, coverage, version_store_bytes, &probe.grant_hint()).await
}

pub struct TransactionContext {
    pub oldest: Option<OpenTransaction>,
    pub cleanup: Option<CleanupSample<MssqlCleanupHorizon>>,
}

pub async fn collect_with<R: SqlServerSession>(
    reader: &mut R,
    coverage: &mut Coverage,
    version_store_bytes: Option<f64>,
    grant_hint: &str,
) -> TransactionContext {
    let observed_from = chrono::Utc::now().to_rfc3339();
    let result = read(reader, Selection::Application).await;
    let observed_until = chrono::Utc::now().to_rfc3339();
    let result = if reader.close().await == SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        result
    };
    let result = result.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied { error.with_hint(grant_hint) } else { error }
    });
    let oldest = record_application_result(coverage, result.as_ref().map_err(Clone::clone), version_store_bytes);
    let cleanup = result.ok().map(|horizon| CleanupSample { observed_from, observed_until, value: horizon });
    TransactionContext { oldest, cleanup }
}
pub fn record_application_result(
    coverage: &mut Coverage,
    result: Result<&MssqlCleanupHorizon>,
    version_store_bytes: Option<f64>,
) -> Option<OpenTransaction> {
    let horizon = coverage.read(&crate::sources::OPEN_TRANSACTIONS, result)?;
    coverage.completed(&crate::sources::OPEN_TRANSACTIONS, usize::from(horizon.oldest_confirmed.is_some()));
    let value = oldest_open_transaction(horizon, version_store_bytes);
    if horizon.oldest_unattributed_versioning.is_some() {
        coverage.partial(
            &crate::sources::OPEN_TRANSACTIONS,
            culprit_model::message!("provider.mssql.transaction.versioning_scope_unknown"),
        );
    }
    if horizon.oldest_confirmed.is_some() && value.is_none() {
        coverage.partial(
            &crate::sources::OPEN_TRANSACTIONS,
            culprit_model::message!("provider.mssql.transaction.age_unavailable"),
        );
    }
    value
}
