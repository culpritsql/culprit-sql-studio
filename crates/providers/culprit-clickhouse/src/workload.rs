use crate::{
    client::{Client, invalid_response},
    identity,
};
use chrono::{DateTime, Utc};
use culprit_clickhouse_knowledge::{
    evidence::{CapturedWorkload, ClickHouseObservation},
    reads::{DeclaredRead, FamilyRow, Identity, QueryFamilies, Read, WorkloadLog, finish_workload, profile_events},
};
use culprit_core::{Result, SnapshotOptions};

pub(crate) use culprit_clickhouse_knowledge::reads::Window;

const SAMPLE_BYTES: usize = 4096;

async fn families(
    client: &Client,
    owner: &Identity,
    read: &Read,
    window: &Window,
    limit: u32,
) -> Result<Vec<FamilyRow>> {
    let mut params = window.parameters(limit);
    params.extend([profile_events(), client.endpoint_labels(), ("text_bytes", SAMPLE_BYTES.to_string())]);
    let rows: Vec<FamilyRow> = client.rows(read.statements[0], params).await?;
    if rows.iter().any(|row| row.node != owner.node) {
        return Err(invalid_response());
    }
    Ok(rows)
}

pub(crate) async fn read(
    client: &Client,
    owner: &Identity,
    options: &SnapshotOptions,
    window: &Window,
) -> Result<CapturedWorkload> {
    let declaration = WorkloadLog::READ;
    let limit = options.top_queries.clamp(1, declaration.row_limit);
    let rows = families(client, owner, &declaration, window, limit).await?;
    finish_workload(rows, owner, window, options.top_queries, options.window_in_minutes())
}

pub(crate) async fn archive(
    client: &Client,
    owner: &Identity,
    window: &Window,
    limit: u32,
) -> Result<crate::health::Capture> {
    let read = QueryFamilies::READ;
    let limit = limit.min(read.row_limit);
    let mut rows = families(client, owner, &read, window, limit + 1).await?;
    let complete = rows.len() <= limit as usize;
    rows.truncate(limit as usize);
    let rows = rows
        .iter()
        .map(|row| row.archive(owner, window).map(ClickHouseObservation::QueryFamily))
        .collect::<Result<_>>()?;
    Ok(crate::health::Capture { rows, complete })
}

/// Compare the top retained families in each requested period. Missing families have unknown coverage:
/// the query log can be sampled, asynchronously flushed or expired independently of the read cap.
pub(crate) async fn periods(
    client: &Client,
    baseline: &culprit_core::changes::Period,
    recent: &culprit_core::changes::Period,
) -> Result<culprit_core::changes::PeriodData> {
    use culprit_core::{
        TimelineSource,
        changes::{PeriodData, PeriodStats, QueryPeriods},
        t,
    };
    let session = client.session()?;
    let owner = identity::read(&session).await?;
    let mut data = PeriodData {
        source: TimelineSource::TerminalQueryLog,
        baseline: baseline.clone(),
        recent: recent.clone(),
        notes: vec![t!("provider.clickhouse.timeline")],
        ..Default::default()
    };
    let mut queries = std::collections::BTreeMap::<String, QueryPeriods>::new();
    for (period, older) in [(baseline, true), (recent, false)] {
        let timestamp = |s: &str| DateTime::parse_from_rfc3339(s).map(|t| t.to_utc()).map_err(|_| invalid_response());
        let window = Window { start: timestamp(&period.start)?, end: timestamp(&period.end)? };
        if window.end <= window.start {
            return Err(invalid_response());
        }
        let rows = families(&session, &owner, &WorkloadLog::READ, &window, WorkloadLog::READ.row_limit).await?;
        let total = rows
            .first()
            .map(|r| PeriodStats::measured(r.population_executions as f64, r.population_elapsed_ms as f64))
            .unwrap_or_default();
        if older {
            data.baseline_total = total;
        } else {
            data.recent_total = total;
        }
        for row in rows {
            let query = queries.entry(row.family.clone()).or_insert_with(|| QueryPeriods {
                query_id: row.family,
                text: row.sample_sql,
                untracked: Some(t!("provider.clickhouse.timeline")),
                ..Default::default()
            });
            let mut stats = PeriodStats::measured(row.executions as f64, row.elapsed_ms as f64);
            stats.max_ms = Some(row.max_ms as f64);
            if older {
                query.baseline = Some(stats);
            } else {
                query.recent = Some(stats);
            }
        }
    }
    // The selected log rows do not establish the fraction of the database workload that was logged.
    data.queries = queries.into_values().collect();
    Ok(data)
}
