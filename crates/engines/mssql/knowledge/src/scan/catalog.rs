//! One bounded SQL Server catalog scan and the visibility that qualifies its evidence.
use super::coverage::index_usage_unreadable;
use crate::catalog::reads::indexes::{IndexRead, IndexState};
use crate::{
    catalog::{
        indexes::MssqlIndexedViewCatalog,
        projection::{CatalogRows, ProjectedTable},
        reads,
    },
    probe::Probe,
    rights,
    session::SqlServerSession,
    sources,
};
use culprit_model::{Capability, Coverage, catalog::MissingIndex, error::Held};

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
    let state = if probe.can_read_dmvs() { IndexState::Use } else { IndexState::CatalogSize };
    let result = reads::indexes::application(client, state).await;
    let mut read = sources::read(outcome, &sources::INDEXES, result, || probe.grant_hint())?;
    outcome.completed(&sources::INDEXES, read.retained_index_rows);
    outcome.unread_counts(&sources::INDEXES, &read.unread_counts);
    if !read.parent_prefix_complete {
        outcome.partial(&sources::INDEXES, culprit_model::message!("provider.mssql.indexed_views.parent_prefix"));
    }
    if read.state == IndexState::Use {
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
        Ok(started) => tables.iter_mut().for_each(|table| table.row.counted_from = Some(started.from.clone())),
        Err(error) => outcome.source_failed(&sources::SERVER_START, &error),
    }
}

pub async fn collect_schema(client: &mut impl SqlServerSession, probe: &Probe) -> SchemaPart {
    let mut part = SchemaPart::default();
    let dmv = probe.can_read_dmvs();
    let grant = || probe.grant_hint();
    let out = &mut part.outcome;
    if let Some(read) = sources::read(out, &sources::TABLES, reads::tables::application(client, dmv).await, grant) {
        out.completed(&sources::TABLES, read.tables.len());
        out.unread_counts(&sources::TABLES, &read.unread_counts);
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
    let sees_all = reads::visibility::complete(client).await;
    if let Err(error) = &sees_all {
        out.sources_failed(sources::SCHEMA, error);
    }
    let held = |right: &str| held_until_now(probe.held(right), sees_all.as_ref().ok());
    let catalog_complete = held(rights::EVERY_OBJECT) == Held::Yes;
    *out = std::mem::take(out).seen_with(held);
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

/// Somebody can take the right back while the scan reads, and give it after the first rows.
fn held_until_now(before: Held, sees_all: Option<&bool>) -> Held {
    match (before, sees_all) {
        (Held::Yes, Some(false)) => Held::No,
        (Held::Yes, None) => Held::NotKnown,
        (before, _) => before,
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

    #[tokio::test]
    async fn a_database_state_grant_proves_index_usage_only_when_the_server_returns_it() {
        use crate::catalog::reads::{
            indexes::fixture,
            settings::fixture::{identity, options},
        };
        use crate::session::scripted::refusal;
        use culprit_model::ErrorCode;

        let database_reader = identity(Some("16"), "16.0", crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE);
        let mut metadata = FakeRead::new(vec![Ok(vec![database_reader]), Ok(vec![]), Ok(vec![options()])]);
        let probe = crate::probe::reads::run(&mut metadata).await.unwrap();
        for visible in [true, false] {
            let mut replies = vec![Ok(fixture::columns())];
            if !visible {
                replies.push(Err(refusal(ErrorCode::PermissionDenied, 229)));
            }
            replies.push(Ok(vec![fixture::row()]));
            let mut reader = FakeRead::new(replies);
            let mut coverage = Coverage::default();
            let indexes = collect_indexes(&mut reader, &probe, &mut coverage).await.unwrap();
            assert_eq!(indexes.retained_index_rows, 1);
            let index = &indexes.table_indexes[0].row;
            assert_eq!(index.reads.is_some(), visible);
            assert_eq!(index.counters_since.is_some(), visible);
            assert_eq!(coverage.has(Capability::IndexUsage), visible);
        }
    }

    #[test]
    fn a_right_counts_only_if_the_login_had_it_from_the_first_row_to_the_last() {
        for (before, sees_all, held) in [
            (Held::Yes, Some(true), Held::Yes),
            (Held::Yes, Some(false), Held::No),
            (Held::Yes, None, Held::NotKnown),
            (Held::No, Some(true), Held::No),
            (Held::NotKnown, Some(true), Held::NotKnown),
        ] {
            assert_eq!(held_until_now(before, sees_all.as_ref()), held, "{before:?} {sees_all:?}");
        }
    }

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
            let scan = ScanFixture::shipped(&culprit_mssql_portable::PROFILE)
                .source(sources::MISSING_INDEXES.name, outcome.state)
                .admit();
            assert_eq!(crate::optimizer_index_check::DECLARATION.can_assess_absence(&scan.scan()), kept == 3);
        }
    }
}
