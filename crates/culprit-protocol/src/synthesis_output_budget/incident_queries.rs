//! One saved incident has one shared budget across affected, causal and candidate queries.
//! A detail that will be omitted must still be valid for the role it was assigned.
use crate::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{
        CachedStatementEvidence, DerivedIncidentQuery as Query, MAX_DERIVED_QUERIES,
        validation::leave_long_sql_in_original,
    },
};
use culprit_model::{
    Result,
    derived_diagnosis::DerivedAttributionStatus,
    error_detail::DeliveryProblem,
    i18n::{Message, MessageValue},
    locate_error, message,
    plan::digest,
};
use serde::Serialize;
use std::collections::BTreeSet;

fn valid_roles<Session, Cached: CachedStatementEvidence>(
    affected: &[Query<Session, Cached>],
    culprits: &[Query<Session, Cached>],
    candidates: &[Query<Session, Cached>],
) -> bool {
    affected.iter().chain(candidates).all(|query| query.is_valid() && query.causal_role.is_none())
        && culprits.iter().all(|query| query.is_valid() && query.causal_role.is_some())
}

/// The retained roles determine the only supported attribution, including on replay. A listed culprit has no proof for its
/// statement, so it says only who it was.
pub fn attribution<Q>(culprits: &[Q], candidates: &[Q]) -> DerivedAttributionStatus {
    if !culprits.is_empty() {
        DerivedAttributionStatus::ActorOnly
    } else if !candidates.is_empty() {
        DerivedAttributionStatus::CandidatesOnly
    } else {
        DerivedAttributionStatus::Unestablished
    }
}

pub fn valid_saved_details<Session, Cached: CachedStatementEvidence>(
    affected: &[Query<Session, Cached>],
    culprits: &[Query<Session, Cached>],
    candidates: &[Query<Session, Cached>],
) -> bool {
    affected.len() + culprits.len() + candidates.len() <= MAX_DERIVED_QUERIES
        && valid_roles(affected, culprits, candidates)
}

/// Only byte-identical saved details are duplicates. Preserve the first occurrence and caller order.
pub fn deduplicate<Session: Serialize, Cached: Serialize>(queries: &mut Vec<Query<Session, Cached>>) -> Result<()> {
    let mut keys = BTreeSet::new();
    let mut retained = 0;
    for position in 0..queries.len() {
        let encoded = serde_json::to_vec(&queries[position]).map_err(|_| locate_error!(invalid()))?;
        if keys.insert(digest(&encoded)) {
            queries.swap(retained, position);
            retained += 1;
        }
    }
    queries.truncate(retained);
    Ok(())
}

pub fn limit_details<Session: Serialize, Cached: CachedStatementEvidence>(
    affected: &mut Vec<Query<Session, Cached>>,
    culprits: &mut Vec<Query<Session, Cached>>,
    candidates: &mut Vec<Query<Session, Cached>>,
) -> Result<Option<Message>> {
    for query in affected.iter_mut().chain(&mut *culprits).chain(&mut *candidates) {
        leave_long_sql_in_original(&mut query.sql);
    }
    if !valid_roles(affected, culprits, candidates) {
        return Err(locate_error!(invalid()));
    }
    deduplicate(affected)?;
    deduplicate(culprits)?;
    deduplicate(candidates)?;
    let before = [affected.len(), culprits.len(), candidates.len()];
    if before.iter().sum::<usize>() <= MAX_DERIVED_QUERIES {
        return Ok(None);
    }
    order_by_identity(affected)?;
    order_by_identity(culprits)?;
    order_by_identity(candidates)?;
    // A single affected query can identify its caller. Truncation must never create a false singleton.
    const { assert!(MAX_DERIVED_QUERIES >= 3) };
    // A large affected roster cannot erase every established owner or the only supported candidate.
    let supporting_role = usize::from(!culprits.is_empty() || !candidates.is_empty());
    affected.truncate(MAX_DERIVED_QUERIES - supporting_role);
    let remaining = MAX_DERIVED_QUERIES - affected.len();
    culprits.truncate(remaining);
    candidates.truncate(remaining - culprits.len());
    Ok(Some(message!(
        "view.synthesis.limit.query_details",
        affected = MessageValue::Digits((before[0] - affected.len()).to_string()),
        culprits = MessageValue::Digits((before[1] - culprits.len()).to_string()),
        candidates = MessageValue::Digits((before[2] - candidates.len()).to_string())
    )))
}

fn order_by_identity<Session, Cached: CachedStatementEvidence>(
    queries: &mut Vec<Query<Session, Cached>>,
) -> Result<()> {
    let mut ordered = std::mem::take(queries)
        .into_iter()
        .map(|query| identity_key(&query).map(|key| (key, query)))
        .collect::<Result<Vec<_>>>()?;
    ordered.sort_by(|left, right| left.0.cmp(&right.0));
    *queries = ordered.into_iter().map(|(_, query)| query).collect();
    Ok(())
}

/// Only native identity, role and original references can affect overflow ordering.
fn identity_key<Session, Cached: CachedStatementEvidence>(query: &Query<Session, Cached>) -> Result<Vec<u8>> {
    let mut evidence = query.evidence.iter().map(DiagnosticEvidenceRef::key).collect::<Result<Vec<_>>>()?;
    evidence.sort();
    serde_json::to_vec(&(query.native_identity(), query.causal_role.as_ref().map(|role| role.kind), evidence))
        .map_err(|_| locate_error!(invalid()))
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
