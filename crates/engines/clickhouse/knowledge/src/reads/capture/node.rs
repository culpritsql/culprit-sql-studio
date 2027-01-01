//! A fleet target owns one physical node. Its configured database only supplies a connection.
use super::*;
use crate::{evidence::ClickHouseNodePressure, reads::node_minutes::NodeMinutes};

impl<S: Session> CaptureReader<S> {
    pub(super) async fn node_health(
        &mut self,
        before: &Identity,
        node: &SharedResourceIdentity,
    ) -> Result<OperationalCapture> {
        if &before.node_identity() != node {
            return Err(CollectionStop::SourceChanged.error());
        }
        let started = before.clock()?;
        let window = Window::ending(started, HISTORY_MINUTES)?;
        let labels = self.client.endpoint_labels().to_owned();
        let most = self.budget.max_snapshot_rows;
        let asked = Asked::about(before, &window, &labels);
        let mut lists = self.lists(RecipeKind::NodeHealth.sent_first(), &asked, most).await?;
        let minutes = lists.iter_mut().find(|list| list.read.source.name == NodeMinutes::READ.source.name);
        if let Some(List { read, rows: Ok(minutes) }) = minutes {
            let pressure = ClickHouseNodePressure::latest(&minutes.rows, started.timestamp(), before.uptime_s);
            minutes.rows.splice(0..0, pressure);
            minutes.keep(read.row_limit as usize);
        }
        let mut captured = CapturedSamples::default();
        captured.add_lists(lists, most)?;
        self.add_explanations(&mut captured, RecipeKind::NodeHealth, &asked).await?;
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
}
