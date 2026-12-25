//! The probe and the outcome of each read jointly determine the available capabilities.
use crate::{
    probe::{Probe, QueryStoreProbe},
    sources,
};
use culprit_model::{Capability, Coverage, MissingCapability};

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

/// This login can't read the plan cache either.
pub fn plan_cache_unreadable(outcome: &mut Coverage, probe: &Probe) {
    let missing = probe.missing_dmv_capability(
        Capability::PlanCache,
        culprit_model::message!("provider.mssql.capability.plan_cache_unreadable"),
    );
    outcome.recorded(&sources::PLAN_CACHE, culprit_model::SourceState::Unavailable, missing.reason.message());
    outcome.missing_capability(missing);
}

/// Index usage counters this login can't read.
pub fn index_usage_unreadable(outcome: &mut Coverage, probe: &Probe) {
    outcome.missing_capability(probe.missing_dmv_capability(
        Capability::IndexUsage,
        culprit_model::message!("provider.mssql.capability.index_usage_unreadable"),
    ));
}

/// What the server state views would have delivered, without the permission to read them.
pub fn server_state_unreadable(outcome: &mut Coverage, probe: &Probe) {
    for capability in [Capability::MissingIndexes, Capability::WaitStats] {
        outcome.missing_capability(
            probe.missing_dmv_capability(
                capability,
                culprit_model::message!("provider.mssql.capability.no_server_state"),
            ),
        );
    }
}
