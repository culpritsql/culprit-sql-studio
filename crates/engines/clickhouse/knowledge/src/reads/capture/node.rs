//! A fleet target owns one physical node. Its configured database only supplies a connection.
use super::*;

impl<S: Session> CaptureReader<S> {
    pub(super) async fn node_health(
        &mut self,
        before: &Identity,
        node: &SharedResourceIdentity,
        budget: &CollectionBudget,
    ) -> Result<OperationalCapture> {
        if &before.node_identity() != node {
            return Err(CollectionStop::SourceChanged.error());
        }
        let started = before.clock()?;
        let window = Window::ending(started, HISTORY_MINUTES)?;
        let limit = budget.max_snapshot_rows.min(reads::NodeMinutes::READ.row_limit);
        let mut captured = CapturedSamples::default();
        let read = reads::NodeMinutes::READ;
        match reads::NodeMinutes::capture_node(&self.client, before, &window, limit, &mut self.effort).await {
            Ok(capture) => captured.add(&read, capture)?,
            Err(error) => captured.unavailable(&self.client, &read, error)?,
        }
        self.read_worker_pool(&mut captured, before, budget).await?;
        self.read_work(&mut captured, before, budget).await?;
        let after = self.owner().await?;
        if &after.node_identity() != node || after.target(&self.host, self.port) != before.target(&self.host, self.port)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let partition = crate::evidence::observed_partition(before, &after)?;
        if !partition.is_qualified() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        Ok(OperationalCapture {
            target: CollectionTarget::Shared(node.clone()),
            partition,
            source: CLICKHOUSE_NODE_SOURCE,
            observed_from: instant(started),
            observed_until: instant(after.clock()?),
            records: captured.records,
            sources: captured.sources,
        })
    }

    async fn read_worker_pool(
        &mut self,
        captured: &mut CapturedSamples,
        owner: &Identity,
        budget: &CollectionBudget,
    ) -> Result<()> {
        let read = reads::WorkerPool::READ;
        let body = match reads::worker_pool_admission(owner, budget, captured.records.len())? {
            reads::WorkerPoolAdmission::Ready(body) => body,
            reads::WorkerPoolAdmission::Skipped(stop) => {
                captured.skipped(&read, stop);
                return Ok(());
            }
        };
        self.effort.charge()?;
        match body.capture(&self.client).await {
            Ok(capture) => captured.add(&read, capture),
            Err(error) => captured.unavailable(&self.client, &read, error),
        }
    }

    /// A node in trouble is asked who was at work. Statements that still run aren't in the log.
    async fn read_work(
        &mut self,
        captured: &mut CapturedSamples,
        owner: &Identity,
        budget: &CollectionBudget,
    ) -> Result<()> {
        if !captured.records.iter().filter_map(CapturedFact::observation).any(|row| row.asks_for_work().is_some()) {
            return Ok(());
        }
        let reads: [(Read, NodeWorkRow, u32); 2] = [
            (reads::NodeStatements::READ, ClickHouseObservation::NodeStatement, 1),
            (reads::RunningStatements::READ, ClickHouseObservation::RunningStatement, 0),
        ];
        for (read, observed, others) in reads {
            // The other one of these, and the two last looks at the server's identity.
            self.effort.kept = others + IDENTITY_READS - 1;
            let room = budget.max_snapshot_rows.saturating_sub(captured.records.len() as u32);
            // A row limit says that the log has too much, so it isn't the reason when nobody asked.
            if room == 0 || !self.effort.has_a_spare(self.effort.kept) {
                captured.skipped(&read, CollectionStop::QueryLimit);
            } else {
                match read.capture_work(&self.client, owner, room, &mut self.effort, observed).await {
                    Ok(capture) => captured.add(&read, capture)?,
                    Err(error) => captured.unavailable(&self.client, &read, error)?,
                }
            }
        }
        Ok(())
    }
}
