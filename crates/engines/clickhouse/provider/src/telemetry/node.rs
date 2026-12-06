//! A fleet target owns one physical node. Its configured database only supplies a connection.
use super::*;

impl CaptureReader {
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
        self.queries += 1;
        let limit = budget.max_snapshot_rows.min(reads::NodeMinutes::READ.row_limit);
        let mut captured = CapturedSamples::default();
        let read = reads::NodeMinutes::READ;
        match reads::NodeMinutes::capture_node(&self.client, before, &window, limit).await {
            Ok(capture) => captured.add(&read, capture.rows, capture.complete)?,
            Err(error) => captured.unavailable(&self.client, &read, error)?,
        }
        self.read_worker_pool(&mut captured, before, budget).await?;
        let after = self.owner().await?;
        if &after.node_identity() != node || after.target(&self.host, self.port) != before.target(&self.host, self.port)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let partition = culprit_clickhouse_knowledge::evidence::observed_partition(before, &after)?;
        if !partition.is_qualified() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        self.identity = Some(before.target(&self.host, self.port));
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
        self.queries += 1;
        match body.capture(&self.client).await {
            Ok(capture) => captured.add(&read, capture.rows, capture.complete),
            Err(error) => captured.unavailable(&self.client, &read, error),
        }
    }
}
