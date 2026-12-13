//! One complete existing source owner per point. A failed point is recorded and is never retried.
use super::{SOURCE_QUERY_LIMIT, SOURCE_ROW_LIMIT, options};
use crate::read::NativeRead;
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail},
    conn::Pool,
    read::invalid_data,
    test_support::{owned_case::until_cancelled, save_cost_receipt},
};
use culprit_model::{NativeActivityIdentity, Result, StateSourceCoverage};
use culprit_mssql_knowledge::{
    request_work::memory::NativeExecutionGrant,
    resources::session_read::{NativeReadOwnerBinding, NativeReadWorkState, SessionReadSource},
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::cancellation::CollectionCancellation;
use futures_util::FutureExt;
use std::{panic::AssertUnwindSafe, path::Path, sync::Arc};

pub(super) struct MetadataProbe {
    pub observation: String,
    pub selectors: String,
}

pub(super) struct NativePoint {
    pub native_edition: i64,
    pub native_major: u32,
    pub context: NativeReadContext,
    pub observations: Vec<NativeExecutionGrant>,
    pub source: StateSourceCoverage,
    pub queries: u32,
    pub metadata: MetadataProbe,
}

impl NativePoint {
    /// Initial fixture lookup uses the held actor's exact login generation. Subsequent acceptance compares the
    /// original full request and grant identity; no historical actor is recovered by matching its session number.
    pub fn actor(&self, session: &NativeActivityIdentity) -> Result<Option<&NativeExecutionGrant>> {
        let mut rows = self
            .observations
            .iter()
            .filter(|row| row.request.as_ref().is_some_and(|request| &request.key.session == session));
        let Some(row) = rows.next() else { return Ok(None) };
        if rows.next().is_some() {
            return Err(invalid_data());
        }
        let database = &self.context.target.database().ok_or_else(invalid_data)?.database;
        Ok(row.is_admission_participant(database).then_some(row))
    }

    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "native_engine_edition": self.native_edition,
            "native_major": self.native_major,
            "context": self.context,
            "native_source": self.source,
            "observations": self.observations.iter().map(grant_receipt).collect::<Vec<_>>(),
            "source_queries": self.queries,
        })
    }
}

pub(super) fn grant_receipt(grant: &NativeExecutionGrant) -> serde_json::Value {
    serde_json::json!({
        "source": grant.source,
        "identity": grant.identity,
        "observed_at": grant.observed_at,
        "state": grant.state,
        "request_association": grant.request_association,
        "statement_relationship": grant.statement_relationship,
        "request_key": grant.request.as_ref().map(|request| &request.key),
        "scope": grant.scope,
        "requested_without_offset": grant.requested_without_offset,
        "granted_without_offset": grant.granted_without_offset,
        "requested_kibibytes": grant.requested_kibibytes,
        "required_kibibytes": grant.required_kibibytes,
        "granted_kibibytes": grant.granted_kibibytes,
        "used_kibibytes": grant.used_kibibytes,
        "resource": grant.resource,
        "resource_observation": grant.resource_observation,
        "queue": grant.queue,
    })
}

pub(super) async fn capture(
    pool: Arc<Pool>,
    port: u16,
    password: &str,
    database: &str,
    cancellation: &CollectionCancellation,
    directory: &Path,
    ordinal: usize,
) -> Result<NativePoint> {
    // Preparation owns and awaits its bounded original reader. Only the ready reader below is borrowed by
    // until_cancelled; dropping an open future cannot strand an unreturned native measurement owner.
    let prepared = if cancellation.is_cancelled() {
        Err(CollectionStop::Cancelled.error())
    } else {
        crate::test_support::measured_read(pool.clone(), port, password, database, options().budget).await
    };
    let io = match prepared {
        Ok(io) => io,
        Err(error) => {
            let shutdown = pool.source_shutdown();
            let _ = save_cost_receipt(
                directory,
                &format!("source-point-{ordinal:02}"),
                &serde_json::json!({
                    "status":"preparation-failed", "source_queries":0, "source_query_limit":SOURCE_QUERY_LIMIT,
                    "preparation":null, "measurement_complete":false,
                    "preparation_accounting":"unavailable; preparation may have dispatched work before failure",
                    "shutdown":crate::read::measurement::shutdown_state(shutdown), "error":error, "cost_approval":false,
                }),
            );
            return Err(if shutdown == SourceShutdown::Unconfirmed {
                CollectionStop::CancellationUnconfirmed.error()
            } else {
                error
            });
        }
    };
    let mut reader = ActivityReader::new(io, options(), "127.0.0.1".into(), port);
    let outcome = AssertUnwindSafe(until_cancelled(cancellation, async {
        let mut frame = reader.observe_memory().await?;
        let layout = super::super::fields::observed_layout(
            &frame.grants().first().map(|row| row.available_columns.clone()).unwrap_or_default(),
        );
        let targets = frame
            .activity()
            .records
            .iter()
            .enumerate()
            .filter(|(_, record)| record.current_locator().is_some())
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let metadata = MetadataProbe {
            observation: super::super::sql::observation(
                &layout,
                IdentityDetail::Endpoint,
                frame.context.request_page_server_read_capability,
            ),
            selectors: super::super::super::selectors(frame.activity(), &targets, false)?,
        };
        reader.enrich_memory(&mut frame).await?;
        let context = reader.verify_memory_context(&frame.owner).await?;
        let complete_scope = frame.complete_scope;
        let edition = frame.context.edition;
        let major = frame.context.major;
        let observations = frame.into_observations()?;
        let source = StateSourceCoverage::observed(
            crate::sources::CURRENT_REQUEST_MEMORY.name.into(),
            observations.len() as u32,
            complete_scope,
        );
        Ok((context, source, observations, metadata, edition, major))
    }))
    .catch_unwind()
    .await;
    let queries = reader.query_count();
    // Keep and await this same native owner even when the borrowed read was cancelled or panicked.
    let shutdown = reader.close().await;
    let metrics = reader.session().source_metrics();
    let summary = metrics.as_ref().map(|metrics| -> Result<serde_json::Value> {
        if !metrics.is_valid(ClientReadMetrics::is_valid, ClientReadMetrics::task_count) {
            return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
        }
        serde_json::to_value(culprit_mssql_knowledge::resources::session_read::qualification::CapturedRead {
            client: metrics.client.restricted()?,
            session: metrics.session.clone(),
        })
        .map_err(|_| culprit_model::error_detail::DeliveryProblem::Integrity.error())
    });
    let accounting = reader.session().report();
    let state = match &outcome {
        Ok(Ok(_)) => "completed",
        Ok(Err(_)) => "failed",
        Err(_) => "panicked",
    };
    let receipt = save_cost_receipt(
        directory,
        &format!("source-point-{ordinal:02}"),
        &serde_json::json!({
            "status": state,
            "source_queries": queries,
            "source_query_limit": SOURCE_QUERY_LIMIT,
            "shutdown": crate::read::measurement::shutdown_state(shutdown),
            "source_read_work": summary.as_ref().and_then(|res| res.as_ref().ok()),
            "accounting": accounting,
            "measurement_complete": accounting["measurement_complete"],
            "measurement_scope":"all original capture SQL after separately retained preparation; no login or cold-start cost proof",
            "metrics_error": summary.as_ref().and_then(|res| res.as_ref().err()),
            "error": outcome.as_ref().ok().and_then(|result| result.as_ref().err()),
            "cost_approval": false,
        }),
    );
    if shutdown != SourceShutdown::Quiescent
        || metrics.as_ref().is_some_and(|work| work.has_unconfirmed_work(ClientReadMetrics::has_unconfirmed_work))
    {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    let (context, source, observations, metadata, native_edition, native_major) = match outcome {
        Ok(result) => result?,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    // Native failure/uncertain settlement takes precedence over private receipt/projection failures.
    receipt?;
    let metrics = metrics.ok_or_else(invalid_data)?;
    validate_metrics(&metrics, &context)?;
    if accounting["measurement_complete"] != true
        || queries > SOURCE_QUERY_LIMIT
        || !context.has_qualified_local_owner()
        || observations.len() > SOURCE_ROW_LIMIT as usize
    {
        return Err(invalid_data());
    }
    let point = NativePoint { native_edition, native_major, context, observations, source, queries, metadata };
    save_cost_receipt(directory, &format!("native-point-{ordinal:02}"), &point.snapshot())?;
    Ok(point)
}

fn validate_metrics(metrics: &SourceReadMetrics, context: &NativeReadContext) -> Result<()> {
    if !metrics.is_valid(ClientReadMetrics::is_valid, ClientReadMetrics::task_count)
        || metrics.client.templates.iter().any(|row| row.timeouts > 0 || row.unconfirmed_cancellations > 0)
    {
        return Err(invalid_data());
    }
    let session = metrics.session.as_ref().ok_or_else(invalid_data)?;
    let binding = session.interval.as_deref().map_or(NativeReadOwnerBinding::Unverified, |interval| {
        interval.binding(Some(SessionReadSource { target: &context.target, partition: &context.partition }), || {
            context.database_writable
        })
    });
    if binding != NativeReadOwnerBinding::Matched || session.state(binding) != NativeReadWorkState::Settled {
        return Err(invalid_data());
    }
    Ok(())
}
