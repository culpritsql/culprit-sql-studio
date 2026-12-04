use crate::{
    CleanupBoundary, CleanupExplanation, CleanupHolder, CleanupMechanism, CleanupReference, SourceOutcome, SourceState,
    facts::{EngineFact, PostgresFact},
    source_id,
    telemetry::*,
};
use culprit_model::Result;

pub(crate) fn retention_observation(
    source: impl Into<crate::SourceId>,
    key: impl Into<String>,
    holder: RetentionObservation,
) -> crate::Observation {
    crate::Observation::engine_sample(source, key, PostgresFact::Retention(Box::new(holder)).into())
}

pub(crate) fn reference(row: &RetentionObservation) -> Result<CleanupReference> {
    Ok(CleanupReference {
        source: row.source.clone(),
        observation_key: row.key()?,
        identity: Some(row.identity.clone()),
    })
}

pub(crate) fn boundaries(
    population: Option<&RetentionSnapshot>,
    sources: &[SourceOutcome],
    metadata_complete: bool,
) -> Result<Vec<CleanupBoundary>> {
    let Some(population) = population else { return Ok(vec![]) };
    let source_complete = population.sources.iter().all(|native| {
        sources
            .iter()
            .find(|source| source.source == native.source)
            .is_some_and(|source| matches!(source.state, SourceState::Collected | SourceState::Empty))
    });
    let canonical_complete = sources
        .iter()
        .filter(|source| {
            [source_id::OPEN_TRANSACTIONS, source_id::CLEANUP_SLOTS, source_id::CLEANUP_PREPARED]
                .contains(&source.source.as_str())
        })
        .all(|source| matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::NotApplicable));
    [CleanupHorizon::Data, CleanupHorizon::Catalog, CleanupHorizon::SharedCatalog]
        .into_iter()
        .map(|horizon| {
            let comparable = population
                .holders
                .iter()
                .flat_map(|row| &row.horizons)
                .filter(|native| native.protects.contains(&horizon))
                .all(|native| native.transactions_behind.is_some());
            let oldest_observed =
                population.oldest_observed(horizon).into_iter().map(reference).collect::<Result<_>>()?;
            Ok(CleanupBoundary {
                horizon,
                complete: culprit_postgres_knowledge::cleanup_view::boundary_complete(
                    metadata_complete,
                    source_complete,
                    canonical_complete,
                    comparable,
                    population.is_horizon_complete(horizon),
                ),
                oldest_observed,
            })
        })
        .collect()
}

pub(crate) fn explain(row: &RetentionObservation) -> Result<CleanupExplanation> {
    use culprit_postgres_knowledge::cleanup_view::{self, RetentionReading};
    let words = cleanup_view::explain(RetentionReading {
        holder: row.holder,
        name: &row.name,
        observed_at: &row.observed_at,
        age_seconds: row.age_seconds,
        current_query: row
            .query
            .as_ref()
            .map(|query| query.relationship == RetentionQueryRelationship::ExecutingAtObservation),
        session_unresolved: row.unresolved_session_id.is_some(),
        horizons: &mut row.horizons.iter().map(|horizon| {
            (horizon.native_name.as_str(), horizon.native_value.as_str(), horizon.transactions_behind.as_deref())
        }),
    });
    let mechanism = match row.holder {
        CleanupHolder::Session => CleanupMechanism::SessionHorizon,
        CleanupHolder::ReplicationSlot => CleanupMechanism::ReplicationSlotHorizon,
        CleanupHolder::PreparedTransaction => CleanupMechanism::PreparedTransactionHorizon,
    };
    Ok(CleanupExplanation {
        reference: reference(row)?,
        mechanisms: vec![mechanism],
        title: words.title,
        explanation: words.explanation,
        metrics: words.metrics,
        investigation: words.investigation,
        verify: words.verify,
    })
}
