//! Nothing is sent to a warehouse that lacks a table or a column. It would take the rows without them, and rows that
//! can't be read back as they were written are given up for good.
use super::driver::DeliveryPolicy;
use super::operation::retry_delay_ms;
use super::sink::TelemetrySink;
use super::worker::Report;
use culprit_evidence::delivery::{range::RangeDomain, sign_in::SignIn};
use culprit_model::{Error, Result, error::ErrorCode, error_detail::DeliveryProblem, locate_error};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

/// Why nothing reaches the warehouse, in words.
#[derive(Clone, Default)]
pub struct Obstacles(Arc<Mutex<Known>>);
#[derive(Default)]
struct Known {
    columns: Option<String>,
    sign_in: Option<String>,
}
impl Obstacles {
    /// What the warehouse lacked when it last answered.
    pub fn columns(&self) -> Option<String> {
        self.known().columns.clone()
    }
    /// Why the last sign-in to the warehouse failed, until the warehouse answers.
    pub fn sign_in(&self) -> Option<String> {
        self.known().sign_in.clone()
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn missing(columns: &str) -> Self {
        Self(Arc::new(Mutex::new(Known { columns: Some(columns.into()), sign_in: None })))
    }
    fn known(&self) -> MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub(super) fn failed(&self, error: &Error) {
        if SignIn::of(error) == Some(SignIn::Warehouse) {
            self.known().sign_in = Some(error.message.clone());
        }
    }
    pub(super) fn answered(&self) {
        self.known().sign_in = None;
    }
}

/// Asks until the warehouse has answered once that it lacks nothing. After a restart it asks again.
#[derive(Default)]
pub(super) struct ColumnCheck {
    asking: tokio::sync::Mutex<Asking>,
    obstacles: Obstacles,
}
#[derive(Default)]
struct Asking {
    complete: bool,
    failures: u32,
    not_before: Option<Instant>,
}
impl ColumnCheck {
    pub fn obstacles(&self) -> &Obstacles {
        &self.obstacles
    }

    /// A question without an answer says nothing about the columns, so it changes nothing.
    pub async fn allows_sending<D: RangeDomain>(
        &self,
        sink: &dyn TelemetrySink<D>,
        policy: DeliveryPolicy,
        report: &Report<'_>,
    ) -> Result<bool> {
        let mut asking = self.asking.lock().await;
        if asking.complete {
            return Ok(true);
        }
        if asking.not_before.is_none_or(|at| at <= Instant::now()) {
            let limit = Duration::from_millis(policy.request_timeout_ms.into());
            let error = match tokio::time::timeout(limit, sink.missing_columns()).await {
                Ok(Ok(missing)) => {
                    let error = (!missing.is_empty()).then(|| columns_missing(&missing));
                    let columns = error.as_ref().map(|error| error.message.clone());
                    *self.obstacles.known() = Known { columns, sign_in: None };
                    let Some(error) = error else {
                        asking.complete = true;
                        return Ok(true);
                    };
                    error
                }
                Ok(Err(error)) => {
                    self.obstacles.failed(&error);
                    error
                }
                Err(_) => locate_error!(DeliveryProblem::Transport.error(), "delivery.warehouse.columns_deadline"),
            };
            asking.failures = asking.failures.saturating_add(1);
            let delay = retry_delay_ms("columns", asking.failures, policy.retry_delay_ms, &error);
            asking.not_before = Some(Instant::now() + Duration::from_millis(delay.unsigned_abs()));
            report.emit(None, Err(error))?;
        }
        Ok(self.obstacles.columns().is_none())
    }
}

fn columns_missing(missing: &[String]) -> Error {
    let message = culprit_model::message!("collector.ready.columns_missing", missing = missing.join(", "));
    let error = Error::new(ErrorCode::QueryFailed, message)
        .with_detail(culprit_model::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema));
    locate_error!(error, "delivery.warehouse.columns_exist")
}
