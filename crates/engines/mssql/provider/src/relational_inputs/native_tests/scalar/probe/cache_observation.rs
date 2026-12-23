//! Explicit fixture cache observations grant no replacement reuse or cache-removal authority.
use super::*;
use crate::{
    read::SqlServerSession,
    test_support::{owned_case, save_cost_receipt},
};
use culprit_model::Result;
use culprit_protocol::CollectionStop;
use futures_util::future::LocalBoxFuture;
use serde_json::json;
use std::{fmt::Debug, path::Path};

mod selection;

const DIAGNOSTIC_QUERY_CAP: u32 = 3;
const EXACT_PHASE_QUERY_CAP: u32 = 2;

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in super::super) enum ExactCachePresence {
    Matched,
    NotFound,
}

#[derive(Clone, Copy)]
enum CacheSelection {
    Original,
    CurrentModule,
}
impl CacheSelection {
    fn query_cap(self) -> u32 {
        match self {
            Self::Original => EXACT_PHASE_QUERY_CAP,
            Self::CurrentModule => DIAGNOSTIC_QUERY_CAP,
        }
    }
}

impl Probe {
    /// Establish the exact original selector before source collection. This metadata preparation neither
    /// executes the application statement nor replaces its later exact pre-execution lookup.
    pub(in super::super) fn observe_original_cache_context<'a>(
        &'a self,
        original: &'a CachedStatementContext,
        directory: &'a Path,
        phase: &'static str,
    ) -> LocalBoxFuture<'a, Result<()>> {
        self.observe_cache_context(original, directory, phase, CacheSelection::Original)
    }

    /// A current module point remains diagnostic; it cannot replace the original statement incarnation.
    pub(in super::super) fn observe_current_cache_context<'a>(
        &'a self,
        original: &'a CachedStatementContext,
        directory: &'a Path,
        phase: &'static str,
    ) -> LocalBoxFuture<'a, Result<()>> {
        self.observe_cache_context(original, directory, phase, CacheSelection::CurrentModule)
    }

    fn observe_cache_context<'a>(
        &'a self,
        original: &'a CachedStatementContext,
        directory: &'a Path,
        phase: &'static str,
        selection: CacheSelection,
    ) -> LocalBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            owned_case::require_active(&self.cancellation)?;
            let query_cap = selection.query_cap();
            let mut budget = reader_budget();
            budget.max_queries = query_cap;
            let native_reader = self.native_work.reader();
            let mut reader = ReadSession::new(self.pool.clone(), budget);
            let mut absence = None;
            let outcome = AssertUnwindSafe(async {
                let mut admitted = owned_case::AdmittedRead::new(&mut reader, &self.cancellation);
                let observed = match selection {
                    CacheSelection::Original => selection::observe_original(&mut admitted, self.object, original).await,
                    CacheSelection::CurrentModule => selection::observe(&mut admitted, self.object, original).await,
                };
                absence = observed.absence;
                observed.comparison
            })
            .catch_unwind()
            .await;
            let observed =
                settle_observation(&mut reader, native_reader, outcome, directory, phase, query_cap, self.projection)
                    .await
                    .and_then(metadata::CacheContextComparison::require_original_match);
            // The same settlement owner has closed the reader before either failure is propagated or extra receipt
            // work begins. The completed module absence remains the original error, never a fallback success.
            let diagnostic = match absence {
                Some(absence) => save_cost_receipt(
                    directory,
                    &format!("{phase}-exact-after-module-absence"),
                    &json!({
                        "phase":phase,"module_absence":absence,
                        "same_original_read_session_owner":true,
                        "metadata_queries":reader.queries(),"metadata_query_cap":query_cap,
                        "pool_shutdown_after_reader_close":format!("{:?}",self.pool.source_shutdown()),
                        "driver_connection_generation_bookkeeping":reader.connection_generation(),
                        "driver_generation_is_native_session_identity":false,
                        "original_error_preserved":observed.as_ref().err().map(|error|error.code),
                        "canonical_original_replaced":false,"cache_removal_cause_established":false,
                        "native_cost_approved":false,
                    }),
                ),
                None => Ok(()),
            };
            if observed.is_ok() {
                diagnostic?;
                owned_case::require_active(&self.cancellation)?;
            }
            observed
        })
    }
}

async fn settle_observation<T: serde::Serialize + Debug>(
    reader: &mut ReadSession,
    native_reader: settlement::ReaderWork,
    outcome: std::thread::Result<Result<T>>,
    directory: &Path,
    phase: &'static str,
    query_cap: u32,
    projection: Projection,
) -> Result<T> {
    // One native settlement owner for every result, cancellation and panic in either fixture observation.
    let shutdown = reader.close().await;
    native_reader.closed(shutdown);
    let comparison = outcome.as_ref().ok().and_then(|result| result.as_ref().ok());
    eprintln!(
        "owned scalar cache observation phase={phase}; comparison={comparison:?}; queries={}; shutdown={shutdown:?}",
        reader.queries()
    );
    let receipt = save_cost_receipt(
        directory,
        phase,
        &json!({
            "phase":phase,"comparison":comparison,
            "metadata_queries":reader.queries(),"metadata_query_cap":query_cap,
            "metadata_reader_session_setup_dispatch_cap":1,
            "metadata_read_metrics":projection.metadata_metrics(reader.source_metrics()),"shutdown":format!("{shutdown:?}"),
            "driver_connection_generation_bookkeeping":reader.connection_generation(),
            "driver_generation_is_native_session_identity":false,
            "error":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).map(|error|error.code),
            "current_context_replaces_original":false,
            "cache_transition_cause_established":false,
            "native_cost_approved":false,
        }),
    );
    let result = match outcome {
        Ok(result) => result,
        Err(original) => std::panic::resume_unwind(original),
    };
    let observed = result?;
    if shutdown != SourceShutdown::Quiescent {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    receipt?;
    Ok(observed)
}
