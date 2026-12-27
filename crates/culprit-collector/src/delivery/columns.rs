//! Nothing is sent to a warehouse until it has shown every table and column, and nothing any more once it lacks one or
//! answers with other columns. It would take the rows without them, and rows that can't be read back as they were written
//! are given up for good.
use super::driver::DeliveryPolicy;
use super::operation::{MAX_BACKOFF_MS, retry_delay_ms};
use super::recovery::unreachable;
use super::sink::TelemetrySink;
use super::worker::Report;
use culprit_evidence::{
    analytical::answer::{has_other_columns, may_lack_columns},
    delivery::{range::RangeDomain, sign_in::SignIn},
};
use culprit_model::{Error, Result, error::ErrorCode, error_detail::DeliveryProblem, locate_error, t};
use culprit_protocol::{DeliveryEntry, DeliveryPhase};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

/// Why nothing reaches the warehouse, in words.
#[derive(Clone, Default)]
pub struct Obstacles(Arc<Mutex<Known>>);
#[derive(Default)]
struct Known {
    columns: Option<String>,
    unverified: Option<String>,
    sign_in: Option<String>,
}
impl Obstacles {
    /// What the warehouse lacks, or which columns it answers without.
    pub fn columns(&self) -> Option<String> {
        self.known().columns.clone()
    }
    /// Why the warehouse hasn't said yet which columns it has.
    pub fn unverified_columns(&self) -> Option<String> {
        self.known().unverified.clone()
    }
    /// Why the warehouse let nobody in, until it answers or fails in another way.
    pub fn sign_in(&self) -> Option<String> {
        self.known().sign_in.clone()
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn missing(columns: &str) -> Self {
        Self(Arc::new(Mutex::new(Known { columns: Some(columns.into()), ..Default::default() })))
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn unanswered(reason: &str) -> Self {
        Self(Arc::new(Mutex::new(Known { unverified: Some(reason.into()), ..Default::default() })))
    }
    fn known(&self) -> MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn failed(&self, error: &Error) {
        match SignIn::of(error) {
            Some(SignIn::Warehouse) => self.known().sign_in = Some(error.message.clone()),
            // Whoever is no longer refused has got in. What is wrong now is something else.
            None if unreachable(error) => self.known().sign_in = None,
            Some(SignIn::Archive) | None => {}
        }
    }
    /// The question about the columns got no answer. What was missing before still is, and a failed sign-in says it all.
    fn unanswered_because(&self, error: &Error) {
        self.failed(error);
        let mut known = self.known();
        let is_explained = known.columns.is_some() || SignIn::of(error) == Some(SignIn::Warehouse);
        known.unverified =
            (!is_explained).then(|| t!("collector.ready.columns_unverified", reason = error.message.as_str()));
    }
}

/// Asks until the warehouse has answered once that it lacks nothing. After a restart it asks again, and also after an
/// answer with other columns or a refusal that a dropped column could explain.
#[derive(Default)]
pub(super) struct ColumnCheck {
    asking: tokio::sync::Mutex<Asking>,
    obstacles: Obstacles,
}
#[derive(Default)]
struct Asking {
    /// Nothing is sent before. The question is about every table, so only its answer sets this.
    complete: bool,
    /// When the warehouse last showed every column. A refusal soon after has another reason.
    shown_at: Option<Instant>,
    failures: u32,
    not_before: Option<Instant>,
}
impl ColumnCheck {
    pub fn obstacles(&self) -> &Obstacles {
        &self.obstacles
    }

    /// A question without an answer says nothing about the columns, so sending doesn't start.
    pub async fn allows_sending<D: RangeDomain>(
        &self,
        sink: &dyn TelemetrySink<D>,
        policy: DeliveryPolicy,
        report: &Report<'_>,
    ) -> bool {
        let mut asking = self.asking.lock().await;
        if asking.complete {
            return true;
        }
        if asking.not_before.is_none_or(|at| at <= Instant::now()) {
            let limit = Duration::from_millis(policy.request_timeout_ms.into());
            let error = match tokio::time::timeout(limit, sink.missing_columns()).await {
                Ok(Ok(missing)) => {
                    let error = (!missing.is_empty()).then(|| columns_missing(&missing));
                    let columns = error.as_ref().map(|error| error.message.clone());
                    *self.obstacles.known() = Known { columns, ..Default::default() };
                    let Some(error) = error else {
                        asking.complete = true;
                        asking.shown_at = Some(Instant::now());
                        return true;
                    };
                    error
                }
                Ok(Err(error)) => {
                    self.obstacles.unanswered_because(&error);
                    error
                }
                Err(_) => {
                    let error =
                        locate_error!(DeliveryProblem::Transport.error(), "delivery.warehouse.columns_deadline");
                    self.obstacles.unanswered_because(&error);
                    error
                }
            };
            asking.failures = asking.failures.saturating_add(1);
            let delay = retry_delay_ms("columns", asking.failures, policy.retry_delay_ms, &error);
            asking.not_before = Some(Instant::now() + Duration::from_millis(delay.unsigned_abs()));
            report.emit(None, Err(error));
        }
        false
    }

    /// What the step of a range has shown about the warehouse.
    pub async fn heed(&self, result: &Result<DeliveryEntry>, policy: DeliveryPolicy) {
        match result {
            // The step before the first transfer asks nobody.
            Ok(entry) if entry.phase == DeliveryPhase::DispatchPending => {}
            Ok(_) => self.obstacles.known().sign_in = None,
            Err(error) if has_other_columns(error) => {
                let mut asking = self.asking.lock().await;
                // The steps that were open at the same time say the same.
                if asking.complete {
                    let failures = asking.failures.saturating_add(1);
                    let delay = retry_delay_ms("columns", failures, policy.retry_delay_ms, error);
                    let not_before = Some(Instant::now() + Duration::from_millis(delay.unsigned_abs()));
                    *asking = Asking { complete: false, failures, not_before, ..Default::default() };
                    let text = t!("collector.ready.columns_differ", reason = error.message.as_str());
                    self.obstacles.known().columns = Some(text);
                }
            }
            Err(error) => {
                self.obstacles.failed(error);
                if may_lack_columns(error) {
                    let mut asking = self.asking.lock().await;
                    if asking.shown_at.is_some_and(|at| at.elapsed() >= Duration::from_millis(MAX_BACKOFF_MS.into())) {
                        // Whoever sends next asks first.
                        *asking = Asking { failures: asking.failures, ..Default::default() };
                    }
                }
            }
        }
    }
}

fn columns_missing(missing: &[String]) -> Error {
    let message = culprit_model::message!("collector.ready.columns_missing", missing = missing.join(", "));
    let error = Error::new(ErrorCode::QueryFailed, message)
        .with_detail(culprit_model::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema));
    locate_error!(error, "delivery.warehouse.columns_exist")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_sign_in_is_named_only_while_it_is_what_is_wrong() {
        let obstacles = Obstacles::default();
        obstacles.failed(&SignIn::Warehouse.failed(Error::internal("no token")));
        for other in [SignIn::Archive.failed(Error::internal("no key")), DeliveryProblem::Integrity.error()] {
            obstacles.failed(&other);
            assert_eq!(obstacles.sign_in().as_deref(), Some("no token"), "that says nothing about the warehouse");
        }
        obstacles.failed(&DeliveryProblem::Transport.error());
        assert_eq!(obstacles.sign_in(), None);
    }
}
