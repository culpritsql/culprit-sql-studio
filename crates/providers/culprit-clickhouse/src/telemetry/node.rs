//! A fleet target owns one physical node. Its configured database only supplies a connection.
use super::*;

impl Reader {
    pub(super) async fn node_health(
        &mut self,
        before: &Identity,
        node: &SharedResourceIdentity,
        budget: &CollectionBudget,
    ) -> Result<FrozenObservation> {
        let admitted: culprit_model::SharedResourceIdentity = node.clone().into();
        if before.node_identity() != admitted {
            return Err(CollectionStop::SourceChanged.error());
        }
        let started = before.clock()?;
        let window = Window::ending(started, HISTORY_MINUTES)?;
        self.queries += 1;
        let limit = budget.max_snapshot_rows.min(reads::NodeMinutes::READ.row_limit);
        let mut captured = Captured::default();
        let read = reads::NodeMinutes::READ;
        match health::capture(&read, &self.client, before, &window, limit).await {
            Ok(capture) => {
                let mut rows = ClickHouseNodePressure::latest(&capture.rows, started.timestamp(), before.uptime_s);
                rows.extend(capture.rows);
                let complete = capture.complete && rows.len() <= limit as usize;
                rows.truncate(limit as usize);
                captured.add(&read, rows, complete)?;
            }
            Err(error) => captured.unavailable(&self.client, &read, error)?,
        }
        self.read_worker_pool(&mut captured, before, budget).await?;
        let after = self.owner().await?;
        if after.node_identity() != admitted
            || after.target(&self.host, self.port) != before.target(&self.host, self.port)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let partition = activity::observed_partition(before, &after)?;
        if !partition.is_qualified() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        self.identity = Some(before.target(&self.host, self.port));
        let description = CollectionDescription {
            target: CollectionTarget::Shared(node.clone()),
            partition,
            source: CLICKHOUSE_NODE_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: instant(started),
                observed_until: instant(after.clock()?),
                records: captured.records.len() as u32,
                sources: captured.sources,
            }),
        };
        culprit_core::facts::clickhouse::check_operational_capture(
            &description,
            &captured.records,
            &crate::native_roster(),
        )?;
        Ok(FrozenObservation { description, records: captured.records })
    }

    async fn read_worker_pool(
        &mut self,
        captured: &mut Captured,
        owner: &Identity,
        budget: &CollectionBudget,
    ) -> Result<()> {
        let read = reads::WorkerPool::READ;
        let (until_minute, parameters) =
            match reads::worker_pool_admission(owner, &declared_budget(budget), captured.records.len())? {
                reads::WorkerPoolAdmission::Ready { until_minute, parameters } => (until_minute, parameters),
                reads::WorkerPoolAdmission::Skipped(stop) => {
                    captured.skipped(&read, stop);
                    return Ok(());
                }
            };
        self.queries += 1;
        match self.client.rows(read.statements[0], parameters).await {
            Ok(minutes) if minutes.is_empty() => captured.add(&read, vec![], false),
            Ok(minutes) => {
                let point = ClickHouseWorkerPoolWindow { node: owner.node.clone(), until_minute, minutes };
                let complete = point.complete();
                captured.add(&read, vec![ClickHouseObservation::WorkerPoolWindow(point)], complete)
            }
            Err(error) => captured.unavailable(&self.client, &read, error),
        }
    }
}
