//! A scan asks for the same entries of the error log as a collector, if somebody wants them.
use crate::{
    native_failures::error_log::MysqlErrorLogSnapshot,
    probe::Probe,
    reads::{
        Captured, InstanceRead, RowsFrame, captured,
        native::error_log::{self, NativeFailures},
        session::{QueryRead, SessionHost, confirmed_result},
        sources,
    },
};
use culprit_model::{Coverage, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, SettledSession};
use std::sync::Arc;

pub async fn collect(
    host: Arc<impl SessionHost>,
    requested: bool,
    probe: &Probe,
) -> (Option<MysqlErrorLogSnapshot>, Coverage) {
    collect_from(
        async {
            let mut reader =
                host.bounded(InstanceRead::NativeFailures.declared().bounded(&CollectionBudget::default()));
            confirmed_capture(&mut reader).await
        },
        requested,
        error_log::availability(probe.flavor, &probe.version, probe.performance_schema),
    )
    .await
}

async fn confirmed_capture(reader: &mut (impl QueryRead + SettledSession)) -> Result<Captured<NativeFailures>> {
    let provisional = captured::<NativeFailures>(reader, error_log::MAX_ROWS, None).await;
    confirmed_result(reader, provisional).await
}

/// Poll only on an explicit request with native support. The future owns session creation and settlement.
async fn collect_from(
    acquire: impl std::future::Future<Output = Result<Captured<NativeFailures>>>,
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
            coverage.source_failed(&sources::NATIVE_FAILURES, &error_log::unavailable(availability));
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
        Ok(Captured { frame: RowsFrame { owner, coverage: read, rows }, .. }) => {
            if read.stopped == Some(CollectionStop::RowLimit) {
                coverage.partial(
                    &sources::NATIVE_FAILURES,
                    culprit_model::message!("provider.mysql.native_failures.partial"),
                );
            } else {
                coverage.completed(&sources::NATIVE_FAILURES, rows.len());
            }
            let snapshot = MysqlErrorLogSnapshot {
                source: sources::NATIVE_FAILURES.name.into(),
                observed_from: owner.observed_from,
                observed_until: owner.observed_until,
                resource: Some(owner.member),
                observations: rows,
            };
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
