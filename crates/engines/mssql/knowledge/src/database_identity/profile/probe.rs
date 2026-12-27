//! Recognize a bounded admission check before any native dataset was opened.
//! The caller independently verifies the manifest, empty files, source settlement
//! and a complete connection and statement roster.
use super::GovernanceProjection;
use crate::activity::reads::IdentityDetail;
use crate::database_identity::azure_query_detail;
use crate::local_source::Detail;
use crate::query_store::reads::catalog_sql;
use crate::resources::session_read::qualification::accounting::RecordedSessionWork;
use crate::{instance, local_source};
use culprit_model::{ErrorCode, plan::digest};
use culprit_protocol::{
    ReadConnectionOutcome, ReadConnectionPhase, ReadQueryMetrics,
    read_metrics::{ReadWorkMetrics, session_work::HoldsSessionWork},
};

pub fn is_empty_profile_probe<Native: HoldsSessionWork<RecordedSessionWork>>(
    metrics: &ReadWorkMetrics<Native>,
    first: &ReadConnectionPhase,
    code: ErrorCode,
) -> bool {
    let Some(start) = first.template_id.as_deref() else { return false };
    let queries = &metrics.templates;
    if let [query] = queries.as_slice() {
        return metrics.native_session_work.is_none()
            && start == query.template_id
            && single_check(query, &first.outcome, code);
    }
    if first.outcome != ReadConnectionOutcome::Completed {
        return false;
    }
    // Only the first query has a recorded position. The others are grouped by template.
    let observed = |id: &str| queries.iter().any(|q| q.template_id == id && one_row(q));
    let Some(check) = queries.iter().find(|q| unavailable(q, code)) else { return false };
    if !observed(start) {
        return false;
    }
    let Some(native) = metrics.native_session_work.as_deref() else {
        return queries.len() == 2 && governance_after_edition(start, &check.template_id);
    };
    if !native.session_work().is_some_and(|session| session.has_no_observation()) {
        return false;
    }
    let identity = digest(instance::IDENTITY.as_bytes());
    let prefix = match queries.len() {
        2 => start == identity,
        3 => is_edition(start) && observed(&identity),
        _ => false,
    };
    prefix
        && ((code == ErrorCode::PermissionDenied && check.template_id == digest(instance::EPOCH.as_bytes()))
            || is_azure_context(&check.template_id))
}

fn single_check(query: &ReadQueryMetrics, outcome: &ReadConnectionOutcome, code: ErrorCode) -> bool {
    let id = &query.template_id;
    match outcome {
        ReadConnectionOutcome::Completed if code == ErrorCode::Unsupported => is_edition(id) && one_row(query),
        ReadConnectionOutcome::Completed if code == ErrorCode::NotFound => {
            is_governance(id) && unavailable(query, code)
        }
        ReadConnectionOutcome::Failed { code: ErrorCode::PermissionDenied, .. } => {
            code == ErrorCode::PermissionDenied && unavailable(query, code) && (is_edition(id) || is_governance(id))
        }
        _ => false,
    }
}

fn one_row(query: &ReadQueryMetrics) -> bool {
    query.failures == 0 && query.rows_decoded.get() == 1 && query.charged_value_bytes.get() > 0
}

/// A filtered Azure view completes with zero rows. A denied statement fails without decoding a row.
fn unavailable(query: &ReadQueryMetrics, code: ErrorCode) -> bool {
    query.rows_decoded.get() == 0
        && query.charged_value_bytes.get() == 0
        && matches!((code, query.failures), (ErrorCode::NotFound, 0) | (ErrorCode::PermissionDenied, 1))
}

fn is_edition(id: &str) -> bool {
    id == digest(catalog_sql::EDITION.as_bytes())
        || id == digest(catalog_sql::edition(GovernanceProjection::ConfiguredLogRates).as_bytes())
}

fn is_governance(id: &str) -> bool {
    [GovernanceProjection::Identity, GovernanceProjection::ConfiguredLogRates]
        .into_iter()
        .any(|projection| id == digest(azure_query_detail(projection).as_bytes()))
}

fn governance_after_edition(start: &str, check: &str) -> bool {
    // When the capability is absent the configured-rate probe selects the identity-only projection.
    if start == digest(catalog_sql::EDITION.as_bytes()) {
        return check == digest(azure_query_detail(GovernanceProjection::Identity).as_bytes());
    }
    is_edition(start) && is_governance(check)
}

fn is_azure_context(id: &str) -> bool {
    [Detail::Authority, Detail::Activity, Detail::PageLookup, Detail::TaskSpace]
        .into_iter()
        .any(|detail| id == digest(local_source::query(IdentityDetail::AzureDatabase, detail).as_bytes()))
}
