//! The probe and the outcome of each read jointly determine the available capabilities.
use crate::{
    probe::{Probe, QueryStoreProbe},
    sources,
};
use culprit_model::{
    Capability, Coverage, Error, ErrorCode, MissingCapability, Source, SourceState, error::DatabaseFailure,
};

/// A readable options row allows the workload read to establish its own coverage.
pub fn query_store_account(outcome: &mut Coverage, probe: &Probe) {
    match &probe.query_store {
        QueryStoreProbe::UnsupportedVersion => {
            outcome.not_applicable(
                &sources::QUERY_STORE,
                culprit_model::message!("provider.mssql.capability.query_store_requires"),
            );
            outcome.lacking(
                Capability::IntervalHistory,
                culprit_model::message!("provider.mssql.capability.query_store_missing"),
                None,
            );
        }
        QueryStoreProbe::Failed(error) => {
            if error.code == culprit_model::ErrorCode::PermissionDenied {
                outcome.source_failed_with_action(&sources::QUERY_STORE, error, Some(probe.monitoring_action()));
            } else {
                outcome.source_failed(&sources::QUERY_STORE, error);
            }
        }
        QueryStoreProbe::Present(qs) if !qs.readable() => {
            outcome.recorded(&sources::QUERY_STORE, culprit_model::SourceState::Unavailable, qs.unavailable_message());
            outcome.missing_capability(MissingCapability::sql(
                Capability::IntervalHistory,
                qs.limited_history_message(),
                culprit_model::AdviceSql::from_fragment(
                    culprit_mssql_portable::advice_fragments::ENABLE_CURRENT_QUERY_STORE,
                ),
            ));
        }
        QueryStoreProbe::Present(_) => {}
    }
}

/// Without it, how long the server's counters have been running is unknown.
pub fn server_start(outcome: &mut Coverage, probe: &Probe) {
    if let Err(error) = &probe.started_at {
        outcome.source_failed(&sources::SERVER_START, error);
    }
}

/// Query Store plans whose XML couldn't be read.
pub fn unparsed_plans(count: usize) -> culprit_model::i18n::Message {
    culprit_model::message!(
        "provider.mssql.note.unparsed_plans",
        n = count,
        count = culprit_model::i18n::MessageValue::Digits(count.to_string())
    )
}

/// The probe already says that this login may not read the source, so nobody asks for it. A check takes a source without an
/// outcome for complete.
pub fn not_asked(outcome: &mut Coverage, probe: &Probe, source: &Source) {
    if probe.state_is_unknown() {
        for capability in source.delivers {
            outcome.missing_capability(probe.closed(*capability, source));
        }
        return outcome.recorded(source, SourceState::Unavailable, probe.closed_message(source));
    }
    let refusal = Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None);
    outcome.source_failed_with_action(source, &refusal, Some(probe.monitoring_action()));
}

/// The indexes are there, without what the server counted for them.
pub fn index_usage_unreadable(outcome: &mut Coverage, probe: &Probe) {
    if probe.state_is_unknown() {
        outcome.missing_capability(probe.closed(Capability::IndexUsage, &sources::index_usage()));
    } else {
        outcome.part_closed(&sources::index_usage(), Some(probe.monitoring_action()));
    }
}

/// Sources that a scan asks only if the login may read the server's state.
const SERVER_STATE: &[&Source] = &[
    &sources::COMPILATION_GATEWAYS,
    &sources::COMPILATION_QUEUE,
    &sources::FILE_LATENCY,
    &sources::FORCED_PLANS,
    &sources::FORWARDED_FETCHES,
    &sources::GRANTS,
    &sources::INDEX_CONTENTION,
    &sources::LOGINS,
    &sources::MISSING_INDEXES,
    &sources::OPEN_TRANSACTIONS,
    &sources::PENDING_GRANTS,
    &sources::PERFORMANCE_COUNTERS,
    &sources::PERSISTENT_VERSION_STORE,
    &sources::PLAN_CACHE_USE,
    &sources::PROCESSOR_TOPOLOGY,
    &sources::QUERY_FAMILIES,
    &sources::QUERY_HINTS,
    &sources::TUNING,
    &sources::TUNING_OPTIONS,
    &sources::TUNING_RECOMMENDATIONS,
    &sources::UNENCRYPTED_SESSIONS,
    &sources::VERSION_STORE,
    &sources::WAITS,
    &sources::WAIT_TOTALS,
    &sources::WORKER_QUEUE,
];

/// What the server state views would have delivered, without the permission to read them.
pub fn server_state_unreadable(outcome: &mut Coverage, probe: &Probe) {
    let azure = probe.is_azure_sql_database().then_some(&sources::RESOURCE_USE);
    for source in SERVER_STATE.iter().copied().chain(azure) {
        not_asked(outcome, probe, source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whatever_a_scan_leaves_out_names_the_right_that_it_needs() {
        for source in SERVER_STATE.iter().copied().chain([&sources::RESOURCE_USE, &sources::PLAN_CACHE]) {
            assert!(!source.needs.is_empty(), "{}", source.name);
        }
    }
}
