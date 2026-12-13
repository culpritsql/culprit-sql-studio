//! Words for a selected cleanup retainer. Identity and source receipts stay with the caller.
use crate::retention::{CleanupHorizon, RetentionObservation, RetentionQueryRelationship, RetentionSnapshot};
use culprit_model::{
    Metric, Result, SourceOutcome, SourceState,
    cleanup_report::{CleanupBoundary, CleanupExplanation, CleanupMechanism, CleanupReference},
    format, key,
    resources::CleanupHolder,
    t,
};
use culprit_model::{
    i18n::{Message, ReportText},
    message,
};

pub fn explain(row: &RetentionObservation) -> Result<CleanupExplanation> {
    let detail = match row.holder {
        CleanupHolder::Session => message!("view.cleanup.retainer.session"),
        CleanupHolder::ReplicationSlot => message!("view.cleanup.retainer.slot"),
        CleanupHolder::PreparedTransaction => {
            message!("view.cleanup.retainer.prepared")
        }
    };
    let mut explanation = vec![detail];
    if let Some(query) = &row.query {
        let current = query.relationship == RetentionQueryRelationship::ExecutingAtObservation;
        explanation.push(match current {
            true => message!("view.cleanup.retainer.current_context"),
            false => message!("view.cleanup.retainer.previous_context"),
        });
    } else if row.unresolved_session_id.is_some() {
        explanation.push(message!("view.cleanup.retainer.unresolved_session"));
    }
    let mut metrics = vec![Metric::said_text(key!("view.cleanup.metric.observed"), &row.observed_at)];
    if let Some(age) = row.age_seconds {
        metrics.push(Metric::said_text(
            key!("view.cleanup.metric.age"),
            t!("common.duration.s", n = format::digits(age.to_string())),
        ));
    }
    for horizon in &row.horizons {
        let (name, value, distance) =
            (&horizon.native_name, &horizon.native_value, horizon.transactions_behind.as_deref());
        metrics.push(
            Metric::text(t!("view.cleanup.metric.horizon", name = name), value)
                .keyed(&format!("native-horizon:{}", name)),
        );
        if let Some(distance) = distance {
            metrics.push(
                Metric::text(t!("view.cleanup.metric.distance", name = name), format::digits(distance.to_owned()))
                    .keyed(&format!("native-distance:{}", name)),
            );
        }
    }
    let mechanism = match row.holder {
        CleanupHolder::Session => CleanupMechanism::SessionHorizon,
        CleanupHolder::ReplicationSlot => CleanupMechanism::ReplicationSlotHorizon,
        CleanupHolder::PreparedTransaction => CleanupMechanism::PreparedTransactionHorizon,
    };
    Ok(CleanupExplanation {
        reference: reference(row)?,
        mechanisms: vec![mechanism],
        title: ReportText::from(message!("view.cleanup.retainer.title", name = &row.name)),
        explanation: Message::paragraph(explanation).into(),
        metrics,
        investigation: ReportText::from(message!("view.cleanup.retainer.investigate")),
        verify: ReportText::from(message!("view.cleanup.retainer.verify")),
    })
}

fn reference(row: &RetentionObservation) -> Result<CleanupReference> {
    Ok(CleanupReference {
        source: row.source.clone(),
        observation_key: row.key()?,
        identity: Some(row.identity.clone()),
    })
}

pub fn boundaries(
    population: Option<&RetentionSnapshot>,
    sources: &[SourceOutcome],
    metadata_complete: bool,
    canonical_sources: &[&str],
) -> Result<Vec<CleanupBoundary>> {
    let Some(population) = population else { return Ok(vec![]) };
    let source_complete = population.sources.iter().all(|native| {
        sources
            .iter()
            .find(|source| *source.source == *native.source)
            .is_some_and(|source| matches!(source.state, SourceState::Collected | SourceState::Empty))
    });
    let canonical_complete = sources
        .iter()
        .filter(|source| canonical_sources.contains(&source.source.as_str()))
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
                complete: metadata_complete
                    && source_complete
                    && canonical_complete
                    && comparable
                    && population.is_horizon_complete(horizon),
                oldest_observed,
            })
        })
        .collect()
}
