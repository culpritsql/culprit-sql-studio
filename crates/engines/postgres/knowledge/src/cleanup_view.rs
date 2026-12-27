//! Qualify captured or replayed cleanup retainers before describing the original holders.
use crate::retention::{MAX_RETENTION_HOLDERS, RetentionCoverage, RetentionSourceCoverage, oldest_retention_holders};
use crate::scan_sources::{CLEANUP_PREPARED, CLEANUP_SLOTS, OPEN_TRANSACTIONS};
use culprit_check_kit::{
    maintenance::RetentionDetails,
    own_cleanup::{CleanupParts, invalid_cleanup},
};
use culprit_model::coverage::consistent_source;
use culprit_model::locate_error;
use std::collections::{BTreeMap, BTreeSet};

use crate::retention::{CleanupHorizon, RetentionObservation, RetentionQueryRelationship, RetentionSnapshot};
use culprit_model::{
    Metric, Result, SourceId, SourceOutcome, SourceState,
    cleanup_report::{CleanupBoundary, CleanupExplanation, CleanupMechanism, CleanupReference},
    format, key,
    resources::CleanupHolder,
    t,
};
use culprit_model::{
    i18n::{Message, ReportText},
    message,
};

fn explain(row: &RetentionObservation) -> Result<CleanupExplanation> {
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
        let (name, value, distance) = (&horizon.native_name, &horizon.native_value, horizon.transactions_behind);
        metrics.push(
            Metric::text(t!("view.cleanup.metric.horizon", name = name), value)
                .keyed(&format!("native-horizon:{}", name)),
        );
        if let Some(distance) = distance {
            metrics.push(
                Metric::text(t!("view.cleanup.metric.distance", name = name), format::digits(distance.into()))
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

const CANONICAL_SOURCES: [&str; 3] = [OPEN_TRANSACTIONS.name, CLEANUP_SLOTS.name, CLEANUP_PREPARED.name];

pub fn is_cleanup_source(source: &str) -> bool {
    source == RetentionCoverage::SOURCE || CANONICAL_SOURCES.contains(&source)
}

/// The sources of the report: those of this read, those that every read of cleanup asks, and what the read itself
/// recorded about one that the scan doesn't mention.
pub(crate) fn report_sources(population: &RetentionSnapshot, scanned: &[SourceOutcome]) -> Vec<SourceOutcome> {
    let names = population.cleanup_sources().collect::<BTreeSet<_>>();
    let mut selected = scanned
        .iter()
        .filter(|read| names.contains(read.source.as_str()) || is_cleanup_source(&read.source))
        .cloned()
        .collect::<Vec<_>>();
    for read in &population.sources {
        if !selected.iter().any(|outcome| *outcome.source == *read.source)
            && let Ok(source) = SourceId::parse(&read.source)
        {
            selected.push(SourceOutcome { source, state: read.state, reason: None });
        }
    }
    selected
}

impl RetentionSnapshot {
    pub fn cleanup_sources(&self) -> impl Iterator<Item = &str> {
        self.sources
            .iter()
            .map(|source| source.source.as_str())
            .chain(self.coverage.native_sources.iter().map(String::as_str))
            .chain(self.holders.iter().map(|holder| holder.source.as_str()))
    }

    fn agrees_with(&self, sources: &[SourceOutcome]) -> bool {
        self.sources.iter().all(|native| {
            let rows = self.holders.iter().filter(|holder| holder.source == native.source);
            let source = sources.iter().find(|source| *source.source == *native.source);
            consistent_source(source, rows.map(|holder| holder.source.as_str()))
        })
    }

    pub fn usable_for_cleanup(&self, database: &str, sources: &[SourceOutcome]) -> bool {
        self.is_valid()
            && self.holders.iter().all(|holder| holder.fits_database_capture(database))
            && self.agrees_with(sources)
    }

    /// A damaged read can still prove an individual observation, never a complete horizon.
    pub fn recover_holders(
        &self,
        database: &str,
        invalid: &mut BTreeSet<String>,
    ) -> Vec<(String, &RetentionObservation)> {
        invalid.insert(RetentionCoverage::SOURCE.to_owned());
        let mut identities = BTreeMap::<_, Option<_>>::new();
        for holder in &self.holders {
            if !holder.is_valid() || !holder.fits_database_capture(database) {
                invalid.insert(holder.source.clone());
                continue;
            }
            let Ok(key) = holder.key() else {
                invalid.insert(holder.source.clone());
                continue;
            };
            identities
                .entry((holder.source.as_str(), key))
                .and_modify(|value| {
                    *value = None;
                    invalid.insert(holder.source.clone());
                })
                .or_insert(Some(holder));
        }
        identities.into_iter().filter_map(|((_, key), row)| Some((key, row?))).collect()
    }
}

/// What a whole population says that one read of this server brought.
pub fn explain_population(population: &RetentionSnapshot, sources: &[SourceOutcome]) -> Result<CleanupParts> {
    let retained = retention_details(Some(population), Vec::new(), None, sources)?;
    Ok(CleanupParts { retained, ..CleanupParts::default() })
}

/// Whole snapshots and per-row captures are alternative evidence for the same population.
pub(crate) fn retention_details<'a>(
    original: Option<&'a RetentionSnapshot>,
    mut holders: Vec<&'a RetentionObservation>,
    metadata: Option<&RetentionCoverage>,
    sources: &[SourceOutcome],
) -> Result<RetentionDetails> {
    let invalid = || locate_error!(invalid_cleanup());
    if let Some(snapshot) = original {
        if !holders.is_empty() || metadata.is_some() || !snapshot.is_valid() || !snapshot.agrees_with(sources) {
            return Err(invalid());
        }
        holders.extend(&snapshot.holders);
    }
    let coverage = original.map(|population| &population.coverage).or(metadata);
    if holders.len() > MAX_RETENTION_HOLDERS
        || coverage.is_some_and(|coverage| {
            !coverage.is_valid() || holders.iter().any(|holder| !coverage.native_sources.contains(&holder.source))
        })
    {
        return Err(invalid());
    }
    let outcome = |name: &str| sources.iter().find(|source| source.source == name);
    let known = outcome(RetentionCoverage::SOURCE)
        .map_or(original.is_some(), |outcome| outcome.state == SourceState::Collected);
    let mut result = RetentionDetails {
        order_unknown: holders.iter().any(|row| row.horizons.iter().any(|h| h.transactions_behind.is_none())),
        coverage_unknown: coverage.is_some() || !holders.is_empty(),
        ..Default::default()
    };
    if let Some(coverage) = coverage {
        let replayed;
        let states = if let Some(snapshot) = original {
            Some(snapshot.sources.as_slice())
        } else {
            replayed = coverage
                .native_sources
                .iter()
                .map(|name| Some(RetentionSourceCoverage { source: name.clone(), state: outcome(name)?.state }))
                .collect::<Option<Vec<_>>>();
            replayed.as_deref()
        };
        if let Some(states) = states {
            if original.is_none() && !coverage.valid_population(states, holders.iter().copied()) {
                return Err(invalid());
            }
            result.boundaries = boundaries(coverage, states, &holders, sources, known)?;
            result.coverage_unknown = !known;
        } else {
            result.source_unknown = true;
        }
    }
    result.entries = holders.into_iter().map(explain).collect::<Result<_>>()?;
    Ok(result)
}

fn boundaries(
    coverage: &RetentionCoverage,
    states: &[RetentionSourceCoverage],
    holders: &[&RetentionObservation],
    sources: &[SourceOutcome],
    metadata_complete: bool,
) -> Result<Vec<CleanupBoundary>> {
    let source_complete = states.iter().all(|native| {
        sources
            .iter()
            .find(|source| *source.source == *native.source)
            .is_some_and(|source| matches!(source.state, SourceState::Collected | SourceState::Empty))
    });
    let canonical_complete = sources
        .iter()
        .filter(|source| CANONICAL_SOURCES.contains(&source.source.as_str()))
        .all(|source| matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::NotApplicable));
    [CleanupHorizon::Data, CleanupHorizon::Catalog, CleanupHorizon::SharedCatalog]
        .into_iter()
        .map(|horizon| {
            let oldest_observed = oldest_retention_holders(holders.iter().copied(), horizon)
                .into_iter()
                .map(reference)
                .collect::<Result<_>>()?;
            Ok(CleanupBoundary {
                horizon,
                complete: metadata_complete
                    && source_complete
                    && canonical_complete
                    && coverage.complete_observations(states, holders.iter().copied(), horizon),
                oldest_observed,
            })
        })
        .collect()
}
