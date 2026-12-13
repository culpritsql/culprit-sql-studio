//! Explicit scan acquisition over the same native diagnostic reader used by background collection.
use crate::native_failures::error_log::MysqlErrorLogSnapshot;
use crate::{
    probe::Probe,
    reads::native::{self, error_log, error_log::context},
    reads::session::{QueryRead, SessionHost, confirmed_result},
    reads::sources,
};
use culprit_model::{Coverage, Error, ErrorCode, Result, SharedResourceIdentity};
use culprit_protocol::SettledSession;
use culprit_protocol::{CollectionBudget, CollectionStop};
use std::sync::Arc;

// Owned setup takes seven statements. Scan acquisition takes another seven; frozen collection verification
// takes three more. Cancellation control retains its own cleanup admission after this ordinary-query budget.
const MAX_QUERIES: u32 = 24;

pub fn budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: MAX_QUERIES,
        max_snapshot_rows: error_log::MAX_ROWS as u32,
        page_rows: error_log::MAX_ROWS as u32,
        page_bytes: 1024 * 1024,
        total_bytes: 8 * 1024 * 1024,
        statement_timeout_ms: 2_000,
        total_timeout_ms: 10_000,
        ..Default::default()
    }
}

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let native = budget();
    CollectionBudget {
        max_queries: requested.max_queries.min(native.max_queries),
        max_snapshot_rows: requested.max_snapshot_rows.min(native.max_snapshot_rows),
        page_rows: requested.page_rows.min(native.page_rows),
        page_bytes: requested.page_bytes.min(native.page_bytes),
        total_bytes: requested.total_bytes.min(native.total_bytes),
        statement_timeout_ms: requested.statement_timeout_ms.min(native.statement_timeout_ms),
        total_timeout_ms: requested.total_timeout_ms.min(native.total_timeout_ms),
        ..requested.clone()
    }
}

pub struct Capture {
    pub context: context::Context,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: error_log::Observations,
}

impl Capture {
    pub fn into_parts(self) -> (MysqlErrorLogSnapshot, context::Context) {
        let snapshot = MysqlErrorLogSnapshot {
            source: sources::NATIVE_FAILURES.name.into(),
            observed_from: self.observed_from,
            observed_until: self.observed_until,
            resource: Some(self.context.instance.resource.clone()),
            observations: self.observations.rows,
        };
        (snapshot, self.context)
    }
}

pub async fn capture<R: QueryRead>(
    reader: &mut R,
    limit: usize,
    expected: Option<&SharedResourceIdentity>,
) -> Result<Capture> {
    let (context, observed_from) = context::read(reader).await?;
    if expected.is_some_and(|expected| expected != &context.instance.resource) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let observations = error_log::read(reader, limit).await.map_err(source_error)?;
    let (after, observed_until) = context::read(reader).await?;
    if after != context {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(Capture { context, observed_from, observed_until, observations })
}

fn source_error(error: Error) -> Error {
    if error.code == ErrorCode::PermissionDenied && error.detail.is_none() {
        error.with_hint(culprit_model::message!("provider.mysql.native_failures.permissions"))
    } else {
        error
    }
}

pub async fn collect(
    host: Arc<impl SessionHost>,
    requested: bool,
    probe: &Probe,
) -> (Option<MysqlErrorLogSnapshot>, Coverage) {
    collect_from(
        async {
            let mut reader = host.bounded(bounded_budget(&CollectionBudget::default()));
            confirmed_capture(&mut reader).await
        },
        requested,
        error_log::availability(probe.flavor, &probe.version, probe.performance_schema),
    )
    .await
}

async fn confirmed_capture(reader: &mut (impl QueryRead + SettledSession)) -> Result<Capture> {
    let provisional = capture(reader, error_log::MAX_ROWS, None).await;
    confirmed_result(reader, provisional).await
}

/// Poll only on an explicit request with native support. The future owns session creation and settlement.
async fn collect_from(
    acquire: impl std::future::Future<Output = Result<Capture>>,
    requested: bool,
    availability: error_log::Availability,
) -> (Option<MysqlErrorLogSnapshot>, Coverage) {
    let mut coverage = Coverage::default();
    if !requested {
        coverage.not_applicable(
            &sources::NATIVE_FAILURES,
            culprit_model::message!("provider.native_failures.not_requested"),
        );
        return (None, coverage);
    }
    if availability != error_log::Availability::Available {
        if availability == error_log::Availability::InstrumentationDisabled {
            coverage.source_failed(&sources::NATIVE_FAILURES, &context::unavailable(availability));
        } else {
            let reason = match availability {
                error_log::Availability::UnsupportedProduct => {
                    culprit_model::message!("provider.mysql.native_failures.mariadb")
                }
                _ => culprit_model::message!("provider.mysql.native_failures.version"),
            };
            coverage.not_applicable(&sources::NATIVE_FAILURES, reason);
        }
        return (None, coverage);
    }
    match acquire.await {
        Ok(captured) => {
            if captured.observations.truncated {
                coverage.partial(
                    &sources::NATIVE_FAILURES,
                    culprit_model::message!("provider.mysql.native_failures.partial"),
                );
            } else {
                coverage.completed(&sources::NATIVE_FAILURES, captured.observations.rows.len());
            }
            let (snapshot, _) = captured.into_parts();
            if !snapshot.is_valid() {
                coverage.source_failed(&sources::NATIVE_FAILURES, &native::invalid());
                return (None, coverage);
            }
            (Some(snapshot), coverage)
        }
        Err(error) => {
            coverage.source_failed(&sources::NATIVE_FAILURES, &error);
            if let Some(hint) = error.hint_source() {
                coverage.note(sources::NATIVE_FAILURES.name, hint);
            }
            (None, coverage)
        }
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
