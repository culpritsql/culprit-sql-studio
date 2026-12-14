//! Operational failures and allocation limits from the current database's catalogs and statistics.
use crate::maintenance::FreezeAge;
use crate::scan::ScanOperations;
use crate::scan_counters::*;
use crate::scan_sources as sources;
use culprit_model::Coverage;
use culprit_protocol::text_query::{QueryRead, query, query_one};

pub async fn collect(client: &mut impl QueryRead, version: u32, database: &str) -> (ScanOperations, Coverage) {
    let mut coverage = Coverage::default();
    let mut operations = ScanOperations::default();
    if let Some(rows) =
        coverage.read_rows(&crate::PostgresRead::Freeze.source(), query(client, crate::maintenance::FREEZE_SQL).await)
    {
        operations.freeze_ages = rows.iter().filter_map(FreezeAge::decode).collect();
    }
    let archived = query(client, &archive_query())
        .await
        .and_then(|rows| rows.iter().map(archive_row).collect::<culprit_model::Result<Vec<_>>>());
    let archive_source = crate::PostgresRead::Archiver.source();
    if let Some(rows) = coverage.read_rows(&archive_source, archived) {
        operations.counters.extend(rows.into_iter().filter_map(archive_failures));
    }
    if let Some(sql) = subscription_query(version) {
        if let Some(rows) = coverage.read_rows(&sources::SUBSCRIPTION_ERRORS, query(client, &sql).await) {
            operations.counters.extend(rows.iter().flat_map(subscription_failures));
        }
    } else {
        coverage.not_applicable(
            &sources::SUBSCRIPTION_ERRORS,
            culprit_model::message!("provider.postgres.coverage.subscription_errors"),
        );
    }
    if let Some(rows) = coverage.read_rows(&sources::STANDBY_CONFLICTS, query(client, &standby_conflicts_query()).await)
    {
        operations.counters.extend(rows.iter().filter_map(|row| standby_conflicts(row, database)));
    }
    if let Some(sql) = checksum_query(version) {
        let reading = query_one(client, &sql)
            .await
            .and_then(|row| row.as_ref().map(|row| checksum_failures(row, database)).transpose());
        if let Some(counter) = coverage.read(&sources::CHECKSUM_FAILURES, reading) {
            // A measured zero completes the read. Only a recorded failure belongs in the incident list.
            coverage.completed(&sources::CHECKSUM_FAILURES, usize::from(counter.is_some()));
            operations.counters.extend(counter.filter(|counter| counter.count > 0.0));
        }
    } else {
        coverage.not_applicable(
            &sources::CHECKSUM_FAILURES,
            culprit_model::message!("provider.postgres.coverage.checksum_failures"),
        );
    }
    if version >= 100_000 {
        let result = query(client, &crate::catalog_scan::sequence_query(None)).await.and_then(|rows| {
            rows.iter().map(crate::reads::native::sequences::decode).collect::<culprit_model::Result<Vec<_>>>()
        });
        if let Some(rows) = coverage.read_rows(&sources::SEQUENCE_CAPACITY, result) {
            operations
                .sequences
                .extend(rows.iter().filter_map(|row| crate::catalog_scan::project_sequence(&row.catalog.properties)));
        }
    } else {
        coverage.not_applicable(
            &sources::SEQUENCE_CAPACITY,
            culprit_model::message!("provider.postgres.coverage.sequences"),
        );
    }
    (operations, coverage)
}

#[cfg(test)]
mod tests;
