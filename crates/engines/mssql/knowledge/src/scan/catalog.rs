//! One bounded SQL Server catalog scan and the visibility that qualifies its evidence.
use super::coverage::index_usage_unreadable;
use crate::catalog::reads::indexes::IndexRead;
use crate::{
    catalog::{
        indexes::MssqlIndexedViewCatalog,
        projection::{CatalogRows, ProjectedIndex},
        reads::{self, indexes::lifetime::usage_counted_since},
    },
    probe::{self, Probe},
    session::SqlServerSession,
    sources,
};
use culprit_model::{Capability, Coverage};

#[derive(Default)]
pub struct SchemaPart {
    pub indexed_views: Option<Box<MssqlIndexedViewCatalog>>,
    pub rows: CatalogRows,
    pub outcome: Coverage,
}

pub async fn collect_index_usage_lifetime(
    client: &mut impl SqlServerSession,
    probe: &Probe,
    indexes: &mut [ProjectedIndex],
    outcome: &mut Coverage,
) {
    let since = match usage_counted_since(client, probe.started_at.as_deref(), chrono::Utc::now).await {
        Ok(since) => since,
        Err(_) => {
            outcome.note(sources::INDEXES.name, culprit_model::message!("provider.mssql.index_usage.lifetime_unknown"));
            None
        }
    };
    indexes.iter_mut().for_each(|index| index.row.counters_since = since.clone());
}

async fn collect_indexes(
    client: &mut impl SqlServerSession,
    probe: &Probe,
    outcome: &mut Coverage,
) -> Option<IndexRead> {
    let result = reads::indexes::application(client, probe.can_read_dmvs()).await;
    let mut read = sources::read(outcome, &sources::INDEXES, result, || probe.grant_hint())?;
    outcome.completed(&sources::INDEXES, read.retained_index_rows);
    if !read.parent_prefix_complete {
        outcome.partial(&sources::INDEXES, culprit_model::message!("provider.mssql.indexed_views.parent_prefix"));
    }
    if read.with_usage {
        collect_index_usage_lifetime(client, probe, &mut read.table_indexes, outcome).await;
        outcome.delivered(Capability::IndexUsage);
    } else {
        index_usage_unreadable(outcome, probe);
    }
    Some(read)
}

pub async fn collect_schema(client: &mut impl SqlServerSession, probe: &Probe) -> SchemaPart {
    let mut part = SchemaPart::default();
    let dmv = probe.can_read_dmvs();
    let grant = || probe.grant_hint();
    let out = &mut part.outcome;
    let mut catalog_complete = probe.can_view_definition == Some(true);
    if let Some(read) = sources::read(out, &sources::TABLES, reads::tables::application(client, dmv).await, grant) {
        out.completed(&sources::TABLES, read.tables.len());
        catalog_complete &= read.complete_scope;
        part.rows.tables = read.tables;
        out.delivered(Capability::TableStats);
    }
    let indexes = collect_indexes(client, probe, out).await;
    part.rows.columns = sources::read_rows(out, &sources::COLUMNS, reads::columns::application(client).await, grant)
        .unwrap_or_default();
    part.rows.foreign_keys =
        sources::read_rows(out, &sources::FOREIGN_KEYS, reads::foreign_keys::application(client).await, grant)
            .unwrap_or_default();
    part.rows.constraints =
        sources::read_rows(out, &sources::CONSTRAINTS, reads::constraints::read(client).await, grant)
            .unwrap_or_default();
    if let Some(read) = sources::read(out, &sources::STATISTICS, reads::statistics::application(client).await, grant) {
        out.completed(&sources::STATISTICS, read.statistics.len());
        if !read.properties_complete {
            out.partial(&sources::STATISTICS, culprit_model::message!("provider.mssql.statistics.partial_properties"));
        }
        part.rows.statistics = read.statistics;
        out.delivered(Capability::Statistics);
    }
    if dmv {
        let missing = reads::missing_indexes::application(client).await;
        if let Some(read) = sources::read(out, &sources::MISSING_INDEXES, missing, grant) {
            out.completed(&sources::MISSING_INDEXES, read.indexes.len());
            if let Some(error) = read.query_link_failure {
                out.source_failed(&sources::MISSING_INDEXES, &error);
            }
            part.rows.missing_indexes = read.indexes;
            out.delivered(Capability::MissingIndexes);
        }
    }
    match reads::visibility::complete(client).await {
        Ok(complete) => catalog_complete &= complete,
        Err(error) => out.sources_failed(sources::SCHEMA, &error),
    }
    if !catalog_complete {
        let reason = if probe.can_view_definition.is_none() {
            probe::permission_unknown("VIEW DEFINITION")
        } else {
            culprit_model::message!("provider.mssql.catalog.partial_metadata")
        };
        restrict_catalog_scope(out, reason);
    }
    if let Some(source) = out.outcomes().into_iter().find(|row| row.source == sources::INDEXES.name) {
        let complete =
            matches!(source.state, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty);
        let mut views = MssqlIndexedViewCatalog {
            source,
            parent_prefix_complete: false,
            retained_index_rows: None,
            indexes: Vec::new(),
        };
        if let Some(read) = indexes {
            part.rows.indexes = read.table_indexes;
            views.indexes = read.indexed_views;
            views.retained_index_rows = Some(read.retained_index_rows as u32);
            views.parent_prefix_complete = read.parent_prefix_complete && catalog_complete && complete;
        }
        part.indexed_views = Some(Box::new(views));
    }
    part
}

pub fn restrict_catalog_scope(outcome: &mut Coverage, reason: culprit_model::i18n::Message) {
    let collected = outcome.outcomes();
    let mut restricted = false;
    for source in sources::SCHEMA {
        if collected.iter().any(|result| {
            result.source == source.name
                && matches!(result.state, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty)
        }) {
            outcome.recorded(source, culprit_model::SourceState::Partial, reason.clone());
            restricted = true;
        }
    }
    if restricted {
        outcome.note(culprit_model::coverage::CATALOG_SOURCE, reason);
    }
}
