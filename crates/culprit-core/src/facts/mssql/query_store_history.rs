//! Bind the observed Query Store namespace, acquisition owner and execution groups to their capture.

use crate::telemetry::*;
use culprit_model::time::SourceContinuity;
use culprit_mssql::query_store::{
    history::{HistoryMetadata, HistoryRecheck},
    waits,
};
use culprit_protocol::{
    QueryHistoryDescription, QueryHistoryPopulationBinding, QueryHistoryPopulationBindingEntry, SourcePartition,
};

pub(super) fn bind_query_store_source(metadata: &HistoryMetadata) -> CollectionDescription {
    CollectionDescription {
        target: metadata.owner.target.clone(),
        partition: SourcePartition::Target,
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        observation: SourceObservation::QueryHistory(bind_query_store_history(metadata)),
        continuity: SourceContinuity::Unverified,
    }
}

fn bind_query_store_history(metadata: &HistoryMetadata) -> QueryHistoryDescription {
    let population_binding = match &metadata.population_catalog {
        Some(catalog) if !catalog.partitioned => QueryHistoryPopulationBinding::Unpartitioned,
        Some(catalog) => QueryHistoryPopulationBinding::Dimensions {
            bindings: catalog
                .populations
                .iter()
                .map(|population| QueryHistoryPopulationBindingEntry {
                    qualifiers: HistoryMetadata::population_qualifiers(&population.identity),
                    population: population.identity.clone(),
                })
                .collect(),
        },
        None => QueryHistoryPopulationBinding::Unknown,
    };
    QueryHistoryDescription {
        interval: metadata.interval.clone(),
        acquisition_owner: Some(Box::new(metadata.owner.clone())),
        population_catalog: metadata.population_catalog.clone(),
        population_binding,
        dimensions: metadata.dimensions(),
        native_properties: metadata.settings.native_properties(),
        waits: Some(waits::semantics(metadata.settings.wait_capture)),
    }
}

pub(super) fn bind_query_store_completion(
    source: &CollectionDescription,
    recheck: HistoryRecheck,
) -> culprit_model::error::Result<SourceCompletion> {
    let history = bind_query_store_history(&recheck.metadata);
    if !history.is_valid() {
        return Err(culprit_mssql::row::invalid_data());
    }
    if source.completed(SourceCompletion::QueryHistory(Box::new(history))).is_err() {
        return Ok(SourceCompletion::Changed);
    }
    Ok(match recheck.complete_membership()? {
        Some(metadata) => SourceCompletion::QueryHistory(Box::new(bind_query_store_history(&metadata))),
        None => SourceCompletion::Changed,
    })
}
