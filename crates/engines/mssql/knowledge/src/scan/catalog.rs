//! One bounded SQL Server catalog scan and the visibility that qualifies its evidence.
use super::coverage::index_usage_unreadable;
use crate::catalog::reads::indexes::IndexRead;
use crate::{
    catalog::{
        indexes::MssqlIndexedViewCatalog,
        projection::{CatalogRows, ProjectedTable},
        reads,
    },
    probe::{self, Probe},
    session::SqlServerSession,
    sources,
};
use culprit_model::{Capability, CountedFrom, CounterStart, Coverage, catalog::MissingIndex};

#[derive(Default)]
pub struct SchemaPart {
    pub indexed_views: Option<Box<MssqlIndexedViewCatalog>>,
    pub rows: CatalogRows,
    pub outcome: Coverage,
}

fn date_index_usage(read: &mut IndexRead, outcome: &mut Coverage) {
    let since = read.counted_since.take().unwrap_or_else(|| {
        outcome.note(sources::INDEXES.name, culprit_model::message!("provider.mssql.index_usage.lifetime_unknown"));
        // Without a start, the counters prove nothing about the time before this scan.
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
    });
    for index in &mut read.table_indexes {
        index.row.counters_since = index.row.reads.map(|_| since.clone());
    }
}

async fn collect_indexes(
    client: &mut impl SqlServerSession,
    probe: &Probe,
    outcome: &mut Coverage,
) -> Option<IndexRead> {
    let result = reads::indexes::application(client, probe.can_read_dmvs()).await;
    let mut read = sources::read(outcome, &sources::INDEXES, result, || probe.grant_hint())?;
    outcome.completed(&sources::INDEXES, read.retained_index_rows);
    outcome.unread_counts(&sources::INDEXES, &read.unread_counts);
    if !read.parent_prefix_complete {
        outcome.partial(&sources::INDEXES, culprit_model::message!("provider.mssql.indexed_views.parent_prefix"));
    }
    if read.with_usage {
        date_index_usage(&mut read, outcome);
        outcome.delivered(Capability::IndexUsage);
    } else {
        index_usage_unreadable(outcome, probe);
    }
    Some(read)
}

async fn collect_missing_indexes(
    client: &mut impl SqlServerSession,
    outcome: &mut Coverage,
    grant: impl FnOnce() -> String,
) -> Vec<MissingIndex> {
    let missing = reads::missing_indexes::application(client).await;
    let Some(read) = sources::read(outcome, &sources::MISSING_INDEXES, missing, grant) else { return Vec::new() };
    outcome.completed(&sources::MISSING_INDEXES, read.indexes.len());
    outcome.unread_counts(&sources::MISSING_INDEXES, &read.unread_counts);
    if let Some(error) = read.query_link_failure {
        outcome.source_failed(&sources::MISSING_INDEXES, &error);
    }
    outcome.delivered(Capability::MissingIndexes);
    read.indexes
}

/// Dates the usage counters of every table. The probe's start may be another server's, because its connection went back
/// to the pool. If even that one couldn't be read, this one isn't asked for.
async fn date_table_usage(
    client: &mut impl SqlServerSession,
    probe: &Probe,
    tables: &mut [ProjectedTable],
    outcome: &mut Coverage,
) {
    if tables.is_empty() || probe.started_at.is_err() {
        return;
    }
    match reads::server_start::read(client).await {
        Ok(at) => {
            for table in tables {
                table.row.counted_from = Some(CountedFrom { at: at.clone(), proof: CounterStart::ServerStart });
            }
        }
        Err(error) => outcome.source_failed(&sources::SERVER_START, &error),
    }
}

pub async fn collect_schema(client: &mut impl SqlServerSession, probe: &Probe) -> SchemaPart {
    let mut part = SchemaPart::default();
    let dmv = probe.can_read_dmvs();
    let grant = || probe.grant_hint();
    let out = &mut part.outcome;
    let mut catalog_complete = probe.can_view_definition == Some(true);
    if let Some(read) = sources::read(out, &sources::TABLES, reads::tables::application(client, dmv).await, grant) {
        out.completed(&sources::TABLES, read.tables.len());
        out.unread_counts(&sources::TABLES, &read.unread_counts);
        catalog_complete &= read.complete_scope;
        part.rows.tables = read.tables;
        out.delivered(Capability::TableStats);
    }
    let indexes = collect_indexes(client, probe, out).await;
    if dmv {
        date_table_usage(client, probe, &mut part.rows.tables, out).await;
    }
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
        out.unread_counts(&sources::STATISTICS, &read.unread_counts);
        if !read.properties_complete {
            out.partial(&sources::STATISTICS, culprit_model::message!("provider.mssql.statistics.partial_properties"));
        }
        part.rows.statistics = read.statistics;
        out.delivered(Capability::Statistics);
    }
    if dmv {
        part.rows.missing_indexes = collect_missing_indexes(client, out, grant).await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::reads::missing_indexes::fixture::row,
        row::{Val, replace},
        session::scripted::FakeRead,
    };
    use culprit_check_kit::test_support::ScanFixture;
    use culprit_model::{SourceState, coverage::source_outcome};

    /// Two requests are all we know of, not all there are, so "no missing index" isn't something we can say.
    #[tokio::test]
    async fn a_request_without_its_seek_count_is_left_out_and_nothing_is_concluded_from_its_absence() {
        for (seeks, kept, state) in [(3, 3, SourceState::Collected), (-3, 2, SourceState::Partial)] {
            let request =
                |group, seeks| replace(&row(), &[("group_handle", Val::Int(group)), ("user_seeks", Val::Int(seeks))]);
            let mut reader = FakeRead::new(vec![Ok(vec![request(1, 1), request(2, seeks), request(3, 2)]), Ok(vec![])]);
            let mut coverage = Coverage::default();
            let requests = collect_missing_indexes(&mut reader, &mut coverage, String::new).await;
            assert_eq!(requests.len(), kept);
            assert!(requests.iter().all(|request| request.seeks > 0.0), "a refused count never becomes 0");
            let outcomes = coverage.outcomes();
            let outcome = source_outcome(&outcomes, sources::MISSING_INDEXES.name).unwrap();
            assert_eq!(outcome.state, state);
            assert_eq!(outcome.reason_text().is_some_and(|reason| reason.contains("user_seeks")), kept == 2);
            let scan = ScanFixture::of(&culprit_mssql_portable::PROFILE)
                .source(sources::MISSING_INDEXES.name, outcome.state)
                .admit();
            assert_eq!(crate::optimizer_index_check::DECLARATION.can_assess_absence(&scan.scan()), kept == 3);
        }
    }
}
