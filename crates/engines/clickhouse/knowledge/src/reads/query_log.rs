//! One native family read serves the scan, retained snapshots and workload period comparison.
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Result,
    i18n::ReportText,
    period::{Period, PeriodStats},
    plan::{DefinitionPayload, PayloadUnavailable},
    workload::{HistoryWording, QueryTrend, Timeline, TimelineSource, Workload},
};

use super::{
    CapturedRows, DeclaredRead, FamilyRow, Identity, LogTimeline, QueryFamilies, Session, TimelineRow, Window,
    WorkloadLog, instant, invalid_response, profile_events, query_rows,
};
use crate::evidence::{CapturedWorkload, ClickHouseObservation};

const SAMPLE_BYTES: usize = 4096;

pub const HISTORY_WORDING: HistoryWording = HistoryWording {
    coverage: |share| culprit_model::t!("provider.clickhouse.compare", share = share),
    incomplete: || culprit_model::t!("provider.clickhouse.timeline"),
    plan_switch: None,
};

async fn families<D: DeclaredRead<DriverRow = FamilyRow>>(
    session: &impl Session,
    owner: &Identity,
    window: &Window,
    limit: u32,
    endpoint_labels: &str,
) -> Result<Vec<FamilyRow>> {
    let mut parameters = window.parameters(limit);
    parameters.extend([
        profile_events(),
        ("endpoint_labels", endpoint_labels.to_owned()),
        ("text_bytes", SAMPLE_BYTES.to_string()),
    ]);
    let rows = query_rows::<D>(session, D::READ.statements[0], parameters).await?;
    if rows.iter().any(|row| row.node != owner.node) {
        return Err(invalid_response());
    }
    Ok(rows)
}

impl WorkloadLog {
    pub async fn capture(
        session: &impl Session,
        owner: &Identity,
        window: &Window,
        top_queries: u32,
        requested_minutes: u32,
        endpoint_labels: &str,
    ) -> Result<CapturedWorkload> {
        let limit = top_queries.clamp(1, Self::READ.row_limit);
        let rows = families::<Self>(session, owner, window, limit, endpoint_labels).await?;
        let population = rows.first().map(FamilyRow::population).unwrap_or_default();
        let mut queries = Vec::new();
        let mut resources = BTreeMap::new();
        for row in rows.into_iter().take(top_queries as usize) {
            let mut family =
                row.fact(owner, window, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected })?;
            let statement = family.statement(row.sample_sql);
            if let Some(distribution) = family.resources.take() {
                resources.insert(family.family, *distribution);
            }
            queries.push(statement);
        }
        Ok(CapturedWorkload {
            workload: population.workload(
                instant(window.start),
                instant(window.end),
                f64::from(requested_minutes) / 60.0,
                queries,
            ),
            resources,
        })
    }

    /// Missing families have unknown coverage. The log can be sampled, flushed or expired independently
    /// of the native read cap.
    pub async fn periods(
        session: &impl Session,
        baseline: &Period,
        recent: &Period,
        population: Option<&culprit_model::NativeIdentity>,
    ) -> Result<ComparedPeriods> {
        if population.is_some() {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::message!("model.workload.population_unavailable"),
            ));
        }
        let owner = Identity::read(session).await?;
        Self::compare_periods(session, &owner, baseline, recent, session.endpoint_labels()).await
    }

    pub async fn compare_periods(
        session: &impl Session,
        owner: &Identity,
        baseline: &Period,
        recent: &Period,
        endpoint_labels: &str,
    ) -> Result<ComparedPeriods> {
        let limitation = ReportText::worded(HISTORY_WORDING.incomplete);
        let mut queries = BTreeMap::<String, FamilyPeriods>::new();
        let mut totals = [PeriodStats::default(), PeriodStats::default()];
        for (index, period) in [baseline, recent].into_iter().enumerate() {
            let window = period_window(period)?;
            let rows = families::<Self>(session, owner, &window, Self::READ.row_limit, endpoint_labels).await?;
            totals[index] = rows
                .first()
                .map(|r| PeriodStats::measured(r.population_executions as f64, r.population_elapsed_ms as f64))
                .unwrap_or_default();
            for row in rows {
                let query = queries.entry(row.family.clone()).or_insert_with(|| FamilyPeriods {
                    family: row.family,
                    text: row.sample_sql,
                    baseline: None,
                    recent: None,
                });
                let mut stats = PeriodStats::measured(row.executions as f64, row.elapsed_ms as f64);
                stats.max_ms = Some(row.max_ms as f64);
                if index == 0 {
                    query.baseline = Some(stats);
                } else {
                    query.recent = Some(stats);
                }
            }
        }
        let [baseline_total, recent_total] = totals;
        let compared_ms = queries.values().filter_map(|query| query.baseline.as_ref()?.total_ms).sum::<f64>();
        let recorded_ms = baseline_total.total_ms.filter(|ms| *ms > 0.0);
        // The returned rows do not establish the fraction of the database workload that was logged.
        Ok(ComparedPeriods {
            source: TimelineSource::TerminalQueryLog,
            limitation,
            baseline_total,
            recent_total,
            baseline_share: recorded_ms.map_or(1.0, |recorded| (compared_ms / recorded).min(1.0)),
            queries: queries.into_values().collect(),
        })
    }
}

fn period_window(period: &Period) -> Result<Window> {
    let timestamp = |value| culprit_model::parse_utc_instant(value).map_err(|_| invalid_response());
    let window = Window { start: timestamp(&period.start)?, end: timestamp(&period.end)? };
    if window.end <= window.start {
        return Err(invalid_response());
    }
    Ok(window)
}

pub struct ComparedPeriods {
    pub source: TimelineSource,
    pub limitation: ReportText,
    pub baseline_total: PeriodStats,
    pub recent_total: PeriodStats,
    /// How much of the time recorded in the baseline belongs to `queries`. A read returns the heaviest families only.
    pub baseline_share: f64,
    pub queries: Vec<FamilyPeriods>,
}

pub struct FamilyPeriods {
    pub family: String,
    pub text: String,
    pub baseline: Option<PeriodStats>,
    pub recent: Option<PeriodStats>,
}

impl QueryFamilies {
    pub async fn capture(
        session: &impl Session,
        owner: &Identity,
        window: &Window,
        limit: u32,
        endpoint_labels: &str,
    ) -> Result<CapturedRows> {
        let limit = limit.min(Self::READ.row_limit);
        let mut rows = families::<Self>(session, owner, window, limit + 1, endpoint_labels).await?;
        let complete = rows.len() <= limit as usize;
        rows.truncate(limit as usize);
        let rows = rows
            .iter()
            .map(|row| row.archive(owner, window).map(ClickHouseObservation::QueryFamily))
            .collect::<Result<_>>()?;
        Ok(CapturedRows::new(rows, complete))
    }
}

impl LogTimeline {
    pub async fn attach(
        session: &impl Session,
        owner: &Identity,
        window: &Window,
        workload: &mut Workload,
    ) -> Result<()> {
        let read = TimelineRead::new(window, workload)?;
        let rows = query_rows::<Self>(session, Self::READ.statements[0], read.parameters()).await?;
        read.attach(rows, owner, workload)
    }
}

const MAX_BUCKETS: i64 = 72;
const MAX_FAMILIES: usize = 32;
const MIN_BUCKET_SECONDS: i64 = 60;

struct TimelineRead<'a> {
    window: &'a Window,
    width: i64,
    count: usize,
    trends: BTreeMap<String, QueryTrend>,
}
impl<'a> TimelineRead<'a> {
    fn new(window: &'a Window, workload: &Workload) -> Result<Self> {
        let duration = (window.end - window.start).num_seconds();
        if duration <= 0 {
            return Err(invalid_response());
        }
        let width = ((duration + MAX_BUCKETS - 1) / MAX_BUCKETS).max(MIN_BUCKET_SECONDS);
        let count = ((duration + width - 1) / width) as usize;
        let mut trends = BTreeMap::new();
        let empty =
            QueryTrend { time_ms: vec![Some(0.0); count], executions: vec![Some(0.0); count], ..Default::default() };
        for query in workload.queries.iter().take(MAX_FAMILIES) {
            let family = query.id.parse::<u64>().map_err(|_| invalid_response())?;
            trends.insert(family.to_string(), empty.clone());
        }
        Ok(Self { window, width, count, trends })
    }

    fn parameters(&self) -> super::Parameters {
        let ids = self.trends.keys().cloned().collect::<Vec<_>>().join(",");
        let mut params = self.window.parameters(0);
        params.extend([("width_us", (self.width * 1_000_000).to_string()), ("families", format!("[{ids}]"))]);
        params
    }

    fn attach(mut self, rows: Vec<TimelineRow>, owner: &Identity, workload: &mut Workload) -> Result<()> {
        let mut elapsed = vec![0.0; self.count];
        let mut executions = vec![0.0; self.count];
        let mut buckets = BTreeSet::new();
        for row in rows {
            if row.node != owner.node
                || row.bucket >= self.count
                || row.executions == 0
                || !buckets.insert((row.bucket, row.family.clone()))
            {
                return Err(invalid_response());
            }
            elapsed[row.bucket] += row.elapsed_ms as f64;
            executions[row.bucket] += row.executions as f64;
            if !row.family.is_empty() {
                let trend = self.trends.get_mut(&row.family).ok_or_else(invalid_response)?;
                trend.time_ms[row.bucket] = Some(row.elapsed_ms as f64);
                trend.executions[row.bucket] = Some(row.executions as f64);
            }
        }
        if elapsed.iter().sum::<f64>() != workload.total_time_ms
            || executions.iter().sum::<f64>() != workload.total_executions
            || workload.queries.iter().take(MAX_FAMILIES).any(|query| {
                !self.trends.get(&query.id).is_some_and(|trend| {
                    trend.time_ms.iter().flatten().sum::<f64>() == query.total_time_ms
                        && trend.executions.iter().flatten().sum::<f64>() == query.executions
                })
            })
        {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::QueryFailed,
                culprit_model::message!("provider.clickhouse.window_changed"),
            ));
        }
        for query in &mut workload.queries {
            query.trend = self.trends.remove(&query.id);
        }
        workload.timeline = Some(Timeline {
            source: TimelineSource::TerminalQueryLog,
            starts: (0..self.count)
                .map(|i| instant(self.window.start + chrono::TimeDelta::seconds(self.width * i as i64)))
                .collect(),
            end: instant(self.window.end),
            unknown: Some(executions.iter().map(|n| *n == 0.0).collect()),
            time_ms: elapsed.into_iter().map(Some).collect(),
            executions: executions.into_iter().map(Some).collect(),
        });
        Ok(())
    }
}
