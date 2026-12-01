//! A fleet target owns one physical node. Its configured database only supplies a connection.
use super::*;

pub(super) fn recipe() -> RecipeDescriptor {
    let mut recipe = RecipeDescriptor {
        id: "clickhouse.node-health".into(),
        version: 2,
        purpose: RecipePurpose::Baseline,
        selector: RecipeSelector::Collection(COLLECTION),
        subjects: vec![RecipeSubject::Shared(SharedResourceKind::Node)],
        budget: CollectionBudget {
            max_queries: IDENTITY_READS + 2,
            max_snapshot_rows: HISTORY_MINUTES + 4,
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
        self.read_worker_pool(&mut captured, before, budget).await?;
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
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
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

    async fn read_worker_pool(
        &mut self,
        captured: &mut Captured,
        owner: &Identity,
        budget: &CollectionBudget,
    ) -> Result<()> {
        let source = CLICKHOUSE_WORKER_POOL_SOURCE;
        if budget.max_queries < IDENTITY_READS + 2 {
            captured.skipped(source, CollectionStop::QueryLimit);
            return Ok(());
        }
        if captured.records.len() >= budget.max_snapshot_rows as usize {
            captured.skipped(source, CollectionStop::RowLimit);
            return Ok(());
        }
        let clock = owner.clock()?;
        let until_minute = clock.timestamp().div_euclid(60) * 60;
        let since = until_minute - CLICKHOUSE_WORKER_POOL_MINUTES as i64 * 60;
        if since < clock.timestamp() - i64::from(owner.uptime_s) + 1 {
            captured.skipped(source, CollectionStop::SourceNotReady);
            return Ok(());
        }
        self.queries += 1;
        let params = vec![
            ("node", owner.node.clone()),
            ("server", owner.server_uuid.clone()),
            ("until", crate::identity::parameter(clock)),
            ("minutes", CLICKHOUSE_WORKER_POOL_MINUTES.to_string()),
        ];
        match self.client.rows(crate::queries::WORKER_POOL_WINDOW, params).await {
            Ok(minutes) if minutes.is_empty() => captured.add(source, vec![], false),
            Ok(minutes) => {
                let point = ClickHouseWorkerPoolWindow { node: owner.node.clone(), until_minute, minutes };
                let complete = point.complete();
                captured.add(source, vec![ClickHouseObservation::WorkerPoolWindow(point)], complete)
            }
            Err(error) => captured.unavailable(&self.client, source, error),
        }
    }
}
