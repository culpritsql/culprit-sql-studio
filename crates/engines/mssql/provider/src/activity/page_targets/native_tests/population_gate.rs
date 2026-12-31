//! Pause the original native page population at the boundary before it dispatches the prepared query.
use super::fixture::invalid;
#[cfg(feature = "native-test-support")]
use super::owned_page::PageFixture;
#[cfg(feature = "native-test-support")]
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    read::ReadSession,
};
use crate::{
    read::{NativeRead, Parameter, ReadError, ReadResult, session_work::Observation},
    value::Rec,
};
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::page_waits::capture::ActivityRequestSelector;
#[cfg(feature = "native-test-support")]
use culprit_mssql_knowledge::request_work::page_waits::capture::PagePopulation;
use culprit_mssql_knowledge::session::SqlServerSession;
#[cfg(feature = "native-test-support")]
use culprit_protocol::CollectionBudget;
use culprit_protocol::{CollectionStop, SourceShutdown};
#[cfg(test)]
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const DISPATCH_PREPARATION_TIMEOUT: Duration = Duration::from_secs(3);

struct DispatchPause {
    ready: oneshot::Sender<()>,
    released: oneshot::Receiver<bool>,
}
pub struct GateControl {
    ready: oneshot::Receiver<()>,
    released: oneshot::Sender<bool>,
}
fn dispatch_gate() -> (DispatchPause, GateControl) {
    let (prepared, ready) = oneshot::channel();
    let (released, allowed) = oneshot::channel();
    (DispatchPause { ready: prepared, released: allowed }, GateControl { ready, released })
}

enum Preparation {
    Pending,
    Observed,
    Unavailable,
}
struct GatedRead<R> {
    inner: R,
    pause: Option<DispatchPause>,
    preparation: Preparation,
    original_requests: Vec<ActivityRequestSelector>,
}
#[async_trait::async_trait]
impl<R: NativeRead> SqlServerSession for GatedRead<R> {
    fn observe_session_work(&mut self, observation: Observation) {
        if self.pause.is_some() {
            match &observation {
                Observation::Point(_) => self.preparation = Preparation::Observed,
                Observation::Unavailable(_) => self.preparation = Preparation::Unavailable,
                Observation::Started => {}
            }
        }
        self.inner.observe_session_work(observation);
    }

    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        self.inner.declared_use()
    }
    fn engine(&self) -> culprit_model::Engine {
        self.inner.engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<Vec<Rec>> {
        if matches!(self.preparation, Preparation::Unavailable) && self.pause.take().is_some() {
            return Err(invalid("owned task reader had no typed native preparation point").into());
        }
        let population_dispatch = matches!(self.preparation, Preparation::Observed) && self.pause.is_some();
        if population_dispatch && let Some(pause) = self.pause.take() {
            pause.ready.send(()).map_err(|_| ReadError::Stopped(CollectionStop::Cancelled))?;
            if !pause.released.await.unwrap_or(false) {
                return Err(ReadError::Stopped(CollectionStop::Cancelled));
            }
        }
        let result = self.inner.query(sql, parameters, row_limit).await;
        if population_dispatch && let Ok(rows) = &result {
            eprintln!(
                "{}",
                serde_json::json!({
                    "phase":"owned-native-task-population-before-original-filter",
                    "population":PopulationReceipt::from_rows(rows, &self.original_requests),
                })
            );
        }
        result
    }
    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<Rec>>> {
        self.inner.query_results(sql, parameters, row_limits).await
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.inner.connection_generation()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.pause.take();
        self.inner.close().await
    }
}

impl<R: NativeRead> NativeRead for GatedRead<R> {
    fn source_metrics(&self) -> Option<crate::SourceReadMetrics> {
        self.inner.source_metrics()
    }
}

/// Read-only counts from the same already-returned native population. No statement/session tokens or SQL
/// are printed, and the production decoder still owns filtering, validation and every qualification verdict.
#[derive(Default, serde::Serialize)]
struct PopulationReceipt {
    returned_rows: usize,
    context_only_rows: usize,
    decoded_requests: usize,
    native_task_rows: usize,
    original_request_keys: usize,
    matching_statement_tokens: usize,
    different_statement_tokens: usize,
    missing_statement_tokens: usize,
    other_request_generations: usize,
    decode_failures: usize,
}
impl PopulationReceipt {
    fn from_rows(rows: &[Rec], original: &[ActivityRequestSelector]) -> Self {
        let mut receipt = Self { returned_rows: rows.len(), ..Self::default() };
        for row in rows {
            let record = match crate::activity::rows::record(row) {
                Ok(Some(record)) => record,
                Ok(None) => {
                    receipt.context_only_rows += 1;
                    continue;
                }
                Err(_) => {
                    receipt.decode_failures += 1;
                    continue;
                }
            };
            receipt.decoded_requests += 1;
            match crate::read::optional_text(row, "task_address") {
                Ok(Some(_)) => receipt.native_task_rows += 1,
                Ok(None) => {}
                Err(_) => receipt.decode_failures += 1,
            }
            let Some(original) = original.iter().find(|original| original.key == record.facts.key) else {
                receipt.other_request_generations += 1;
                continue;
            };
            receipt.original_request_keys += 1;
            match &record.facts.statement_identity {
                Some(current) if *current == original.statement_identity => receipt.matching_statement_tokens += 1,
                Some(_) => receipt.different_statement_tokens += 1,
                None => receipt.missing_statement_tokens += 1,
            }
        }
        receipt
    }
}

#[cfg(feature = "native-test-support")]
impl PageFixture<'_> {
    pub fn gated_page_population(
        &self,
        population: PagePopulation,
        budget: &CollectionBudget,
    ) -> Result<(crate::DeclaredCapture<PagePopulation>, GateControl)> {
        let PagePopulation::Paired { requests, .. } = &population else {
            return Err(invalid("owned task dispatch gate received another collection"));
        };
        let pool = self.0.pool.as_ref().ok_or_else(|| invalid("owned task pool absent"))?.clone();
        let (pause, control) = dispatch_gate();
        let reader = GatedRead {
            inner: ReadSession::new(pool, budget.clone()),
            pause: Some(pause),
            preparation: Preparation::Pending,
            original_requests: requests.clone(),
        };
        let options = ReadOptions { budget: budget.clone(), identity: IdentityDetail::Endpoint };
        let reader = ActivityReader::new(reader, options, "127.0.0.1".into(), self.0.port);
        Ok((Box::new(crate::telemetry::HeldReader::new(reader, population)), control))
    }
}

#[cfg(feature = "native-test-support")]
impl GateControl {
    /// Release and settle the original gate even when preparation failed.
    pub async fn release(
        self,
        cancellation: &CancellationToken,
        release: impl std::future::Future<Output = Result<()>>,
    ) -> Result<Instant> {
        release_when_ready(self, cancellation, release).await
    }
}

async fn release_when_ready(
    control: GateControl,
    cancellation: &CancellationToken,
    release: impl std::future::Future<Output = Result<()>>,
) -> Result<Instant> {
    let prepared = match tokio::time::timeout(DISPATCH_PREPARATION_TIMEOUT, control.ready).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(invalid("owned task reader ended before its dispatch gate")),
        Err(_) => Err(CollectionStop::TimedOut.error()),
    };
    if prepared.is_err() {
        cancellation.cancel();
    }
    let released = release.await;
    let at = Instant::now();
    let allowed = prepared.is_ok() && released.is_ok();
    if !allowed {
        cancellation.cancel();
    }
    let _ = control.released.send(allowed);
    prepared?;
    released?;
    Ok(at)
}

#[cfg(test)]
mod tests;
