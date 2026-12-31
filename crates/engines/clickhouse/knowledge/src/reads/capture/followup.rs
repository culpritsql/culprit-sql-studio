use super::*;
use crate::reads::{invalid_response, parameter};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::coverage::{SourcePart, WhyPartial};

fn timestamp(us: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_micros(us).ok_or_else(invalid_response)
}

impl<S: Session> CaptureReader<S> {
    pub(super) async fn followup(
        &mut self,
        focus: &ClickHouseInvestigation,
        owner: &Identity,
        target: &DatabaseIdentity,
        budget: &CollectionBudget,
    ) -> Result<CapturedSamples> {
        if target != &focus.target {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.effort.charge()?;
        let [began, ended] = focus.times();
        let mut asked = vec![
            reads::profile_events(),
            ("endpoint_labels", self.client.endpoint_labels().into()),
            ("node", focus.request.node.clone()),
            ("query_id", focus.request.query_id.clone()),
            ("started_from", parameter(timestamp(*began.start())?)),
            ("started_until", parameter(timestamp(*began.end())?)),
            ("ended_from", parameter(timestamp(*ended.start())?)),
            ("ended_until", parameter(timestamp(*ended.end())?)),
        ];
        asked.extend(reads::query_log::whole_texts());
        let read = reads::RecordedExecution::READ;
        let rows: Vec<reads::ExecutionRow> =
            reads::decode_response(&self.client.query(read.statements[0], asked, read.reach).await?)?;
        if rows.len() > 1 {
            return Err(CollectionStop::InvalidPage.error());
        }
        let Some(row) = rows.into_iter().next() else {
            return Err(CollectionStop::RetentionGap.error());
        };
        let exception = row.exception_name.clone();
        let point = row.observation(focus)?;
        let request = &point.focus.clone();
        let tables = point.tables.clone();
        let family = point.family.clone();
        let mut out = CapturedSamples::default();
        out.add(&reads::RecordedExecution::READ, CapturedRows::new(vec![point.into()], None))?;
        let end = timestamp(request.ended_us)?;
        let earliest_context = end - TimeDelta::microseconds(CLICKHOUSE_PART_CONTEXT_US);
        let start = timestamp(request.started_us)?;
        let limit = budget.max_snapshot_rows;
        if budget.max_queries > reads::required_queries(focus) {
            let rows = limit.saturating_sub(1) / (1 + u32::from(focus.table.is_some()));
            self.read_samples(&mut out, request, start, end, rows.min(reads::QueryMetrics::READ.row_limit)).await?;
        } else {
            out.skipped(&reads::QueryMetrics::READ, CollectionStop::QueryLimit);
        }
        if let Some(table) = &focus.table {
            if !tables.contains(&format!("{}.{}", target.database, table)) {
                return Err(CollectionStop::SourceChanged.error());
            }
            let window = Window { start: earliest_context, end: end + TimeDelta::microseconds(1) };
            let available = limit.saturating_sub(out.records.len() as u32).min(reads::PartHistory::READ.row_limit);
            let mut params = window.parameters(available + 1);
            params.extend([("node", request.node.clone()), ("table", table.clone())]);
            self.read_context(
                &mut out,
                ContextRead { declaration: reads::PartHistory::READ, params, rows: available, full_window: true },
                ClickHouseObservation::PartEvent,
            )
            .await?;
            if reads::keeps_retention_context(&exception) {
                self.read_part_retention(&mut out, focus, table, budget).await?;
            }
        }
        if let Some(earlier) = &focus.earlier_request {
            self.read_plan_comparison(&mut out, owner, focus, earlier, &family, budget).await?;
        }
        Ok(out)
    }
}

struct ContextRead {
    declaration: Read,
    params: reads::Parameters,
    rows: u32,
    full_window: bool,
}

impl<S: Session> CaptureReader<S> {
    async fn read_plan_comparison(
        &mut self,
        out: &mut CapturedSamples,
        owner: &Identity,
        focus: &ClickHouseInvestigation,
        earlier: &ClickHouseRequestIdentity,
        family: &str,
        budget: &CollectionBudget,
    ) -> Result<()> {
        let declaration = reads::PlanComparison::READ;
        // Preserve the execution and its samples when an old or tighter budget is used.
        let stop = if budget.max_queries < reads::required_queries(focus) + 2 {
            Some(CollectionStop::QueryLimit)
        } else if out.records.len() >= budget.max_snapshot_rows as usize {
            Some(CollectionStop::RowLimit)
        } else {
            None
        };
        if let Some(stop) = stop {
            out.skipped(&declaration, stop);
            return Ok(());
        }
        self.effort.charge()?;
        match reads::recorded_plans::comparison(
            &self.client,
            owner,
            family,
            earlier,
            &focus.request,
            budget.max_plan_bytes,
        )
        .await
        {
            Ok(Some(comparison)) => {
                out.add(&declaration, CapturedRows::new(vec![ClickHouseObservation::PlanComparison(comparison)], None))
            }
            Ok(None) => {
                out.add(&declaration, CapturedRows::new(vec![], Some(SourcePart::Because(WhyPartial::LeftOut))))
            }
            Err(error) => out.unavailable(&self.client, &declaration, error),
        }
    }

    async fn read_part_retention(
        &mut self,
        out: &mut CapturedSamples,
        focus: &ClickHouseInvestigation,
        table: &str,
        budget: &CollectionBudget,
    ) -> Result<()> {
        // The execution, its samples, and its part history retain priority under older budgets.
        if budget.max_queries < reads::required_queries(focus) + 2 {
            out.skipped(&reads::PartRetention::READ, CollectionStop::QueryLimit);
            return Ok(());
        }
        let rows = budget.max_snapshot_rows.saturating_sub(out.records.len() as u32).min(reads::MAX_RETENTION_PARTS);
        let params = vec![
            ("node", focus.request.node.clone()),
            ("table", table.to_owned()),
            ("row_limit", (rows + 1).to_string()),
        ];
        self.read_context(
            out,
            ContextRead { declaration: reads::PartRetention::READ, params, rows, full_window: true },
            ClickHouseObservation::PartRetention,
        )
        .await
    }
    async fn read_samples(
        &mut self,
        out: &mut CapturedSamples,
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
            ContextRead { declaration: reads::QueryMetrics::READ, params, rows, full_window: window.start == start },
            ClickHouseObservation::QuerySample,
        )
        .await
    }

    async fn read_context<T: serde::de::DeserializeOwned>(
        &mut self,
        out: &mut CapturedSamples,
        read: ContextRead,
        point: fn(T) -> ClickHouseObservation,
    ) -> Result<()> {
        if read.rows == 0 {
            out.skipped(&read.declaration, CollectionStop::RowLimit);
            return Ok(());
        }
        self.effort.charge()?;
        match self.client.rows::<T>(read.declaration.statements[0], read.params).await {
            Ok(mut rows) => {
                let asked = (!read.full_window).then_some(SourcePart::Because(WhyPartial::OnlyAsked));
                let part = reads::health::first_rows(rows.len(), read.rows as usize).or(asked);
                rows.truncate(read.rows as usize);
                out.add(&read.declaration, CapturedRows::new(rows.into_iter().map(point).collect(), part))
            }
            Err(error) => out.unavailable(&self.client, &read.declaration, error),
        }
    }
}
