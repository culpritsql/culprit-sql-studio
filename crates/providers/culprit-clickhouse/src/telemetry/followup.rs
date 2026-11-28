use super::*;
use crate::{client::invalid_response, identity::parameter, queries, sources};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Execution {
    endpoint: Option<String>,
    node: String,
    query_id: String,
    started_us: i64,
    ended_us: i64,
    family: String,
    outcome: String,
    exception_code: u32,
    query_duration_ms: u64,
    read_rows: u64,
    read_bytes: u64,
    written_rows: u64,
    written_bytes: u64,
    memory_usage: u64,
    profile: BTreeMap<String, u64>,
    tables: Vec<String>,
}
fn timestamp(us: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_micros(us).ok_or_else(invalid_response)
}
pub(super) fn required_queries(focus: &ClickHouseInvestigation) -> u32 {
    IDENTITY_READS + 1 + u32::from(focus.table.is_some())
}

impl Reader {
    pub(super) async fn followup(
        &mut self,
        focus: &ClickHouseInvestigation,
        target: &DatabaseIdentity,
        budget: &CollectionBudget,
    ) -> Result<Captured> {
        if target != &focus.target {
            return Err(CollectionStop::SourceChanged.error());
        }
        let request = &focus.request;
        self.queries += 1;
        let rows: Vec<Execution> = self
            .client
            .rows(
                queries::EXECUTION,
                vec![
                    queries::profile_events(),
                    self.client.endpoint_labels(),
                    ("node", request.node.clone()),
                    ("query_id", request.query_id.clone()),
                    ("started", parameter(timestamp(request.started_us)?)),
                    ("ended", parameter(timestamp(request.ended_us)?)),
                ],
            )
            .await?;
        if rows.len() > 1 {
            return Err(CollectionStop::InvalidPage.error());
        }
        let Some(row) = rows.into_iter().next() else {
            return Err(CollectionStop::RetentionGap.error());
        };
        if row.node != request.node
            || row.query_id != request.query_id
            || row.started_us != request.started_us
            || row.ended_us != request.ended_us
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut out = Captured::default();
        let point = ClickHouseExecution {
            tables: row.tables.clone(),
            endpoint: row.endpoint,
            focus: request.clone(),
            family: row.family,
            outcome: row.outcome,
            exception_code: row.exception_code,
            query_duration_ms: row.query_duration_ms,
            read_rows: row.read_rows,
            read_bytes: row.read_bytes,
            written_rows: row.written_rows,
            written_bytes: row.written_bytes,
            memory_usage: row.memory_usage,
            profile: row.profile,
        };
        out.add(sources::EXECUTION.name, vec![ClickHouseObservation::Execution(point)], true)?;
        let end = timestamp(request.ended_us)?;
        let earliest_context = end - TimeDelta::microseconds(CLICKHOUSE_PART_CONTEXT_US);
        let start = timestamp(request.started_us)?;
        let limit = budget.max_snapshot_rows;
        if budget.max_queries > required_queries(focus) {
            let rows = limit.saturating_sub(1) / (1 + u32::from(focus.table.is_some()));
            self.read_samples(&mut out, request, start, end, rows.min(MAX_ROWS_PER_SOURCE)).await?;
        } else {
            out.skipped(sources::QUERY_METRICS.name, CollectionStop::QueryLimit);
        }
        if let Some(table) = &focus.table {
            if !row.tables.contains(&format!("{}.{}", target.database, table)) {
                return Err(CollectionStop::SourceChanged.error());
            }
            let window = Window { start: earliest_context, end: end + TimeDelta::microseconds(1) };
            let available = limit.saturating_sub(out.records.len() as u32).min(MAX_ROWS_PER_SOURCE);
            let mut params = window.parameters(available + 1);
            params.extend([("node", request.node.clone()), ("table", table.clone())]);
            self.read_context(
                &mut out,
                ContextRead {
                    source: sources::PART_HISTORY.name,
                    sql: queries::PART_HISTORY,
                    params,
                    rows: available,
                    full_window: true,
                },
                ClickHouseObservation::PartEvent,
            )
            .await?;
        }
        Ok(out)
    }
}

struct ContextRead {
    source: &'static str,
    sql: &'static str,
    params: crate::client::Parameters,
    rows: u32,
    full_window: bool,
}

impl Reader {
    async fn read_samples(
        &mut self,
        out: &mut Captured,
        request: &ClickHouseRequestIdentity,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        rows: u32,
    ) -> Result<()> {
        let window = Window { start: start.max(end - TimeDelta::microseconds(CLICKHOUSE_PART_CONTEXT_US)), end };
        let mut params = window.parameters(rows + 1);
        params.extend([("node", request.node.clone()), ("query_id", request.query_id.clone())]);
        self.read_context(
            out,
            ContextRead {
                source: sources::QUERY_METRICS.name,
                sql: queries::QUERY_SAMPLES,
                params,
                rows,
                full_window: window.start == start,
            },
            ClickHouseObservation::QuerySample,
        )
        .await
    }

    async fn read_context<T: serde::de::DeserializeOwned>(
        &mut self,
        out: &mut Captured,
        read: ContextRead,
        point: fn(T) -> ClickHouseObservation,
    ) -> Result<()> {
        if read.rows == 0 {
            out.skipped(read.source, CollectionStop::RowLimit);
            return Ok(());
        }
        self.queries += 1;
        match self.client.rows::<T>(read.sql, read.params).await {
            Ok(mut rows) => {
                let complete = rows.len() <= read.rows as usize && read.full_window;
                rows.truncate(read.rows as usize);
                out.add(read.source, rows.into_iter().map(point).collect(), complete)
            }
            Err(error) => out.unavailable(&self.client, read.source, error),
        }
    }
}
