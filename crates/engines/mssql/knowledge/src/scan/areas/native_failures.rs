//! Preserve the observed event scope and report gaps against the original source.
use crate::native_failures::extended_events::MssqlExtendedEventsSnapshot;
use crate::native_failures::reads::{bounded_budget, collect_staged};
use crate::session::SqlServerSession;
use crate::sources;
use culprit_model::Coverage;
use culprit_protocol::CollectionBudget;
pub async fn collect(sessions: &impl crate::scan::ScanSessions) -> (Option<MssqlExtendedEventsSnapshot>, Coverage) {
    let budget = bounded_budget(&CollectionBudget::default());
    let mut io = sessions.open(budget);
    let (host, port) = sessions.endpoint();
    collect_from(&mut io, host, port).await
}

pub async fn collect_from<R: SqlServerSession>(
    io: &mut R,
    host: &str,
    port: u16,
) -> (Option<MssqlExtendedEventsSnapshot>, Coverage) {
    let mut coverage = Coverage::default();
    let outcome = collect_staged(io, host, port).await;
    let outcome = crate::session::finish(io, outcome).await;
    match outcome {
        Ok((snapshot, read)) => {
            if read.complete_scope {
                coverage.completed(&sources::NATIVE_FAILURES, snapshot.observations.len());
            } else {
                let unknown = || culprit_model::message!("provider.mssql.native_failures.partial");
                coverage.partial(&sources::NATIVE_FAILURES, read.missing_rows_message().unwrap_or_else(unknown));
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
