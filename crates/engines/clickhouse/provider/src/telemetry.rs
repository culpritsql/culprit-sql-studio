//! Freeze a bounded operational snapshot before publishing pages. The exporter receives native typed facts.
mod activity;
mod followup;
mod node;
use crate::{ClickHouseProvider, client::Client, identity};
use culprit_clickhouse_knowledge::evidence::ClickhouseFact;
use culprit_clickhouse_knowledge::reads::{
    self, Availability, DeclaredRead, HISTORY_MINUTES, IDENTITY_READS, Identity, QueryFamilies, Read, RecipeKind,
    Window, instant, scan_health_reads,
};
use culprit_core::read_adapter::{FrozenObservation, FrozenSource, ObservationReader};
use culprit_core::{DatabaseIdentity, Error, ErrorCode, Result, message, telemetry::*};

const COLLECTION: TelemetryCollection = TelemetryCollection::Snapshot(SnapshotDataset::Operational);

pub fn telemetry_recipes() -> Vec<RecipeDescriptor> {
    reads::recipes()
        .map(|declared| {
            let (purpose, selector, subject) = match declared.kind {
                RecipeKind::Operational => {
                    (RecipePurpose::Baseline, RecipeSelector::Collection(COLLECTION), RecipeSubject::Database)
                }
                RecipeKind::RecordedExecution => (
                    RecipePurpose::Investigation,
                    RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution),
                    RecipeSubject::Database,
                ),
                RecipeKind::Activity => (
                    RecipePurpose::Baseline,
                    RecipeSelector::Collection(TelemetryCollection::Activity),
                    RecipeSubject::Database,
                ),
                RecipeKind::CurrentRequestWork => (
                    RecipePurpose::Investigation,
                    RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
                    RecipeSubject::Database,
                ),
                RecipeKind::NodeHealth => (
                    RecipePurpose::Baseline,
                    RecipeSelector::Collection(COLLECTION),
                    RecipeSubject::Shared(SharedResourceKind::Node),
                ),
            };
            let mut recipe = RecipeDescriptor {
                id: declared.id.into(),
                version: declared.version,
                purpose,
                selector,
                subjects: vec![subject],
                budget: host_budget(&declared.budget),
                admission: RecipeAdmission::Unqualified,
            };
            recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(crate::safety::policy(&recipe, &declared)));
            recipe
        })
        .collect()
}

macro_rules! copy_budget {
    ($budget:expr, $kind:path) => {{
        let budget = $budget;
        $kind {
            page_rows: budget.page_rows,
            max_snapshot_rows: budget.max_snapshot_rows,
            page_bytes: budget.page_bytes,
            total_bytes: budget.total_bytes,
            max_sql_bytes: budget.max_sql_bytes,
            max_plan_bytes: budget.max_plan_bytes,
            max_pages: budget.max_pages,
            max_queries: budget.max_queries,
            statement_timeout_ms: budget.statement_timeout_ms,
            total_timeout_ms: budget.total_timeout_ms,
        }
    }};
}

fn host_budget(budget: &culprit_protocol::CollectionBudget) -> CollectionBudget {
    copy_budget!(budget, CollectionBudget)
}

fn declared_budget(budget: &CollectionBudget) -> culprit_protocol::CollectionBudget {
    copy_budget!(budget, culprit_protocol::CollectionBudget)
}

fn investigation_focus(selection: &CollectionSelection) -> Option<&ClickHouseInvestigation> {
    match selection {
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Operational,
            source: None,
            focus: None,
            target: Some(target),
            partition: None,
        } => match target.as_ref() {
            culprit_core::facts::EngineFact::Clickhouse(
                culprit_core::facts::ClickhouseFact::ClickHouseInvestigationScope { focus },
            ) => Some(focus.as_ref()),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn source(
    provider: &ClickHouseProvider,
    request: &CollectionRequest,
    profile: Option<&SourceProfileAdmission>,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    if !telemetry_recipes().iter().any(|r| r.accepts(request)) {
        return Err(Error::new(ErrorCode::Unsupported, message!("collection.unsupported")));
    }
    // Identity at both ends of capture plus final recheck all count against the native query budget.
    let required = match investigation_focus(&request.selection) {
        Some(focus) => reads::required_queries(focus),
        None => IDENTITY_READS + 1,
    };
    if request.budget.max_queries < required {
        return Err(CollectionStop::QueryLimit.error());
    }
    Ok(Box::new(FrozenSource::new(
        Reader {
            client: provider.client.with_budget(&request.budget, profile)?,
            host: provider.host.clone(),
            port: provider.port,
            identity: None,
            queries: 0,
        },
        request,
    )?))
}
struct Reader {
    client: Client,
    host: String,
    port: u16,
    identity: Option<DatabaseIdentity>,
    queries: u32,
}
impl Reader {
    async fn owner(&mut self) -> Result<Identity> {
        self.queries += 1;
        identity::read(&self.client).await
    }
}
#[derive(Default)]
struct Captured {
    records: Vec<TelemetryRecord>,
    sources: Vec<StateSourceCoverage>,
}
impl Captured {
    fn add(&mut self, read: &Read, rows: Vec<ClickHouseObservation>, complete: bool) -> Result<()> {
        self.sources.push(Availability::Observed { records: rows.len() as u32, complete }.coverage(read));
        for point in rows {
            self.records.push(TelemetryRecord::Operational(culprit_core::facts::clickhouse::capture_observation(
                read.source.name,
                ClickhouseFact::Observation(Box::new(point)),
            )?));
        }
        Ok(())
    }

    fn skipped(&mut self, read: &Read, stop: CollectionStop) {
        self.sources.push(Availability::Skipped(stop).coverage(read));
    }

    fn unavailable(&mut self, client: &Client, read: &Read, error: Error) -> Result<()> {
        let availability = Availability::settled_failure(client.protocol_shutdown(), &error).ok_or(error)?;
        self.sources.push(availability.coverage(read));
        Ok(())
    }
}
impl Reader {
    async fn baseline(&mut self, owner: &Identity, window: &Window, budget: &CollectionBudget) -> Result<Captured> {
        let mut out = Captured::default();
        let row_limit = budget.max_snapshot_rows;
        let reads = scan_health_reads();
        let available_reads = reads.len().min((budget.max_queries - IDENTITY_READS - 1) as usize);
        for (index, read) in reads.enumerate() {
            if index >= available_reads {
                out.skipped(read, CollectionStop::QueryLimit);
                continue;
            }
            let remaining = row_limit.saturating_sub(out.records.len() as u32);
            let limit = read.row_limit.min(remaining / (available_reads + 1 - index) as u32);
            self.queries += 1;
            match read.capture_health(&self.client, owner, window, limit).await {
                Ok(capture) => out.add(read, capture.rows, capture.complete)?,
                Err(error) => out.unavailable(&self.client, read, error)?,
            }
        }
        let families = QueryFamilies::READ;
        let remaining = families.row_limit.min(row_limit.saturating_sub(out.records.len() as u32));
        self.queries += 1;
        match QueryFamilies::capture(&self.client, owner, window, remaining, self.client.endpoint_labels()).await {
            Ok(capture) => out.add(&families, capture.rows, capture.complete)?,
            Err(error) => out.unavailable(&self.client, &families, error)?,
        }
        Ok(out)
    }
}

#[async_trait::async_trait]
impl ObservationReader for Reader {
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation> {
        let owner = self.owner().await?;
        let target = owner.target(&self.host, self.port);
        // A profiled source establishes its database incarnation on a new native HTTP session. Every
        // later request requires that same session on ClickHouse (session_check=1) before executing SQL.
        if self.client.profiled() && (target.incarnation.is_none() || !owner.supported_profile()) {
            return Err(CollectionStop::SourceChanged.error());
        }

        if let CollectionSubject::Shared { resource } = &request.subject {
            return self.node_health(&owner, resource, &request.budget).await;
        }
        if matches!(
            &request.selection,
            CollectionSelection::Activity { focus: None }
                | CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::CurrentRequestWork,
                    source: None,
                    focus: Some(SnapshotSelectionFocus::Request(_)),
                    target: None,
                    partition: None,
                }
        ) {
            return self.activity_capture(&owner, request).await;
        }
        let started = owner.clock()?;
        let window = Window::ending(started, HISTORY_MINUTES)?;
        let Captured { records, sources } = match investigation_focus(&request.selection) {
            Some(focus) => self.followup(focus, &owner, &target, &request.budget).await?,
            None => self.baseline(&owner, &window, &request.budget).await?,
        };
        let after = self.owner().await?;
        if after.target(&self.host, self.port) != target {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.identity = Some(target.clone());
        let snapshot = StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: instant(started),
            observed_until: instant(after.clock()?),
            records: records.len() as u32,
            sources,
        };
        let observation = match investigation_focus(&request.selection) {
            Some(focus) => SourceObservation::engine_snapshot(
                snapshot,
                culprit_core::facts::ClickhouseFact::ClickHouseInvestigationScope { focus: Box::new(focus.clone()) },
            ),
            None => SourceObservation::plain_snapshot(snapshot),
        };
        let description = CollectionDescription {
            partition: SourcePartition::Target,
            target: CollectionTarget::Database(target),
            source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation,
        };
        culprit_core::facts::clickhouse::check_operational_capture(&description, &records, &crate::native_roster())?;
        Ok(FrozenObservation { description, records })
    }
    async fn verify(&mut self, description: &CollectionDescription) -> Result<bool> {
        let owner = self.owner().await?;
        if self.identity.as_ref() != Some(&owner.target(&self.host, self.port)) {
            return Ok(false);
        }
        match &description.partition {
            SourcePartition::Target => Ok(true),
            scoped => activity::verifies_partition(&owner, scoped),
        }
    }
    fn query_count(&self) -> u32 {
        self.queries
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        use culprit_protocol::SettledSession;
        match self.client.settle_session().await {
            culprit_protocol::SourceShutdown::Quiescent => SourceShutdown::Quiescent,
            culprit_protocol::SourceShutdown::Unconfirmed => SourceShutdown::Unconfirmed,
        }
    }
}
