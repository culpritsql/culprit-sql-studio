//! Nothing is sent to a warehouse that lacks a table or a column. It would take the rows without them, and rows that
//! can't be read back as they were written are given up for good.
use super::driver::DeliveryPolicy;
use super::operation::retry_delay_ms;
use super::sink::TelemetrySink;
use super::worker::Report;
use culprit_evidence::delivery::range::RangeDomain;
use culprit_model::{Error, Result, error::ErrorCode, error_detail::DeliveryProblem, locate_error};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

/// What the warehouse lacked when it last answered, in words.
#[derive(Clone, Default)]
pub struct MissingColumns(Arc<Mutex<Option<String>>>);
impl MissingColumns {
    pub fn text(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn known(text: &str) -> Self {
        Self(Arc::new(Mutex::new(Some(text.into()))))
    }
    fn set(&self, text: Option<String>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = text;
    }
}

/// Asks until the warehouse has answered once that it lacks nothing. After a restart it asks again.
#[derive(Default)]
pub(super) struct ColumnCheck {
    asking: tokio::sync::Mutex<Asking>,
    missing: MissingColumns,
}
#[derive(Default)]
struct Asking {
    complete: bool,
    failures: u32,
    not_before: Option<Instant>,
}
impl ColumnCheck {
    pub fn missing(&self) -> MissingColumns {
        self.missing.clone()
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
                Ok(Ok(missing)) if missing.is_empty() => {
                    asking.complete = true;
                    self.missing.set(None);
                    return Ok(true);
                }
                Ok(Ok(missing)) => {
                    let error = columns_missing(&missing);
                    self.missing.set(Some(error.message.clone()));
                    error
                }
                Ok(Err(error)) => error,
                Err(_) => locate_error!(DeliveryProblem::Transport.error(), "delivery.warehouse.columns_deadline"),
            };
            asking.failures = asking.failures.saturating_add(1);
            let delay = retry_delay_ms("columns", asking.failures, policy.retry_delay_ms, &error);
            asking.not_before = Some(Instant::now() + Duration::from_millis(delay.unsigned_abs()));
            report.emit(None, Err(error))?;
        }
        Ok(self.missing.text().is_none())
    }
}

fn columns_missing(missing: &[String]) -> Error {
    let message = culprit_model::message!("collector.ready.columns_missing", missing = missing.join(", "));
    let error = Error::new(ErrorCode::QueryFailed, message)
        .with_detail(culprit_model::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema));
    locate_error!(error, "delivery.warehouse.columns_exist")
}
