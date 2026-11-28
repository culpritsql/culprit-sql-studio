//! A fleet target owns one physical node. Its configured database only supplies a connection.
use super::*;

pub(super) fn recipe() -> RecipeDescriptor {
    let mut recipe = RecipeDescriptor {
        id: "clickhouse.node-health".into(),
        version: 1,
        purpose: RecipePurpose::Baseline,
        selector: RecipeSelector::Collection(COLLECTION),
        subjects: vec![RecipeSubject::Shared(SharedResourceKind::Node)],
        budget: CollectionBudget {
            max_queries: IDENTITY_READS + 1,
            max_snapshot_rows: HISTORY_MINUTES + 3,
            ..Default::default()
        },
        admission: RecipeAdmission::Unqualified,
    };
    recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(crate::safety::policy(&recipe)));
    recipe
}

impl Reader {
    pub(super) async fn node_health(
        &mut self,
        before: &Identity,
        node: &SharedResourceIdentity,
        budget: &CollectionBudget,
    ) -> Result<FrozenObservation> {
        if &before.node_identity() != node {
            return Err(CollectionStop::SourceChanged.error());
        }
        let started = before.clock()?;
        let window = Window::ending(started, HISTORY_MINUTES)?;
        self.queries += 1;
        let limit = budget.max_snapshot_rows.min(MAX_ROWS_PER_SOURCE);
        let mut captured = Captured::default();
        let source = Read::NodeMinute.source().name;
        match Read::NodeMinute.capture(&self.client, before, &window, limit).await {
            Ok(capture) => {
                let mut rows = ClickHouseNodePressure::latest(&capture.rows, started.timestamp(), before.uptime_s);
                rows.extend(capture.rows);
                let complete = capture.complete && rows.len() <= limit as usize;
                rows.truncate(limit as usize);
                captured.add(source, rows, complete)?;
            }
            Err(error) => captured.unavailable(&self.client, source, error)?,
        }
        let after = self.owner().await?;
        if after.node_identity() != *node || after.target(&self.host, self.port) != before.target(&self.host, self.port)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let partition = activity::observed_partition(before, &after)?;
        if !partition.is_qualified() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        self.identity = Some(before.target(&self.host, self.port));
        Ok(FrozenObservation {
            description: CollectionDescription {
                target: CollectionTarget::Shared(node.clone()),
                partition,
                source: CLICKHOUSE_NODE_SOURCE.into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::Snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::Operational,
                    observed_from: instant(started),
                    observed_until: instant(after.clock()?),
                    records: captured.records.len() as u32,
                    sources: captured.sources,
                }),
            },
            records: captured.records,
        })
    }
}
