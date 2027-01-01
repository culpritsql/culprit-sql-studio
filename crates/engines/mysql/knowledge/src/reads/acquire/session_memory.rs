//! A scan asks for the same session allocations as a collector, if somebody wants them.
use crate::{
    probe::Probe,
    reads::{
        Captured, InstanceRead, RowsFrame, captured,
        native::session_memory::{self as native_memory, SessionMemory},
        session::{QueryRead, SessionHost, confirmed_result},
        sources,
    },
    session_memory::SessionMemorySnapshot,
};
use culprit_model::{Coverage, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, SettledSession};
use std::sync::Arc;

pub async fn collect(
    host: Arc<impl SessionHost>,
    requested: bool,
    probe: &Probe,
) -> (Option<SessionMemorySnapshot>, Coverage) {
    collect_from(
        async {
            let mut reader = host.bounded(InstanceRead::SessionMemory.declared().bounded(&CollectionBudget::default()));
            confirmed_capture(&mut reader).await
        },
        requested,
        native_memory::availability(probe.flavor, &probe.version, probe.performance_schema),
    )
    .await
}

async fn confirmed_capture(reader: &mut (impl QueryRead + SettledSession)) -> Result<Captured<SessionMemory>> {
    let provisional = captured::<SessionMemory>(reader, native_memory::MAX_ROWS, None).await;
    confirmed_result(reader, provisional).await
}

/// Poll only on an explicit request with native support. The future owns session creation and settlement.
async fn collect_from(
    acquire: impl std::future::Future<Output = Result<Captured<SessionMemory>>>,
    requested: bool,
    availability: native_memory::Availability,
) -> (Option<SessionMemorySnapshot>, Coverage) {
    let mut coverage = Coverage::default();
    if !requested {
        coverage
            .not_applicable(&sources::SESSION_MEMORY, culprit_model::message!("provider.session_memory.not_requested"));
        return (None, coverage);
    }
    if availability != native_memory::Availability::Available {
        if availability == native_memory::Availability::InstrumentationDisabled {
            coverage.source_failed(&sources::SESSION_MEMORY, &native_memory::unavailable(availability));
        } else {
            coverage
                .not_applicable(&sources::SESSION_MEMORY, native_memory::unavailable(availability).message_source());
        }
        return (None, coverage);
    }
    match acquire.await {
        Ok(Captured { proof, frame, gap }) => {
            let RowsFrame { owner, coverage: read, rows } = frame;
            if read.stopped == Some(CollectionStop::RowLimit) {
                coverage.partial(
                    &sources::SESSION_MEMORY,
                    culprit_model::message!("provider.mysql.session_memory.partial"),
                );
            } else if proof.leaves_out_memory_of(&rows) {
                coverage.partial(
                    &sources::SESSION_MEMORY,
                    culprit_model::message!("provider.mysql.session_memory.tracking_disabled"),
                );
            } else if let Some(error) = &gap {
                coverage.partly_failed(&sources::SESSION_MEMORY, error, sources::SESSION_MEMORY.needs);
            } else if read.why_partial.is_some() {
                coverage.partial(
                    &sources::SESSION_MEMORY,
                    culprit_model::message!("provider.mysql.session_memory.context_disabled"),
                );
            } else {
                coverage.completed(&sources::SESSION_MEMORY, rows.len());
            }
            if let Some(error) = &gap {
                coverage.note(sources::SESSION_MEMORY.name, error.message_source());
            }
            let snapshot = SessionMemorySnapshot {
                source: sources::SESSION_MEMORY.name.into(),
                observed_from: owner.observed_from,
                observed_until: owner.observed_until,
                resource: owner.member,
                observations: rows,
            };
            (Some(snapshot), coverage)
        }
        Err(error) => {
            coverage.source_failed(&sources::SESSION_MEMORY, &error);
            if let Some(hint) = error.hint_source() {
                coverage.note(sources::SESSION_MEMORY.name, hint);
            }
            (None, coverage)
        }
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
