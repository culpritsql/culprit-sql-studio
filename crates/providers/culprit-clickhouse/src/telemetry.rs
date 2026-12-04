//! Freeze a bounded operational snapshot before publishing pages. The exporter receives native typed facts.
mod activity;
mod followup;
mod node;
use crate::{
    ClickHouseProvider,
    client::Client,
    health::Read,
    identity::{Identity, instant},
    workload::Window,
};
use culprit_core::read_adapter::{FrozenObservation, FrozenSource, ObservationReader};
use culprit_core::{DatabaseIdentity, Error, ErrorCode, Result, message, source_id, telemetry::*};

const HISTORY_MINUTES: u32 = 15;
// Initial identity, post-read identity and the final source verification.
const IDENTITY_READS: u32 = 3;

const MAX_ROWS_PER_SOURCE: u32 = 128;
const COLLECTION: TelemetryCollection = TelemetryCollection::Snapshot(SnapshotDataset::Operational);

pub fn telemetry_recipes() -> Vec<RecipeDescriptor> {
    let mut baseline = RecipeDescriptor {
        id: "clickhouse.operational".into(),
        version: 4,
        purpose: RecipePurpose::Baseline,
        selector: RecipeSelector::Collection(COLLECTION),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget {
            max_snapshot_rows: MAX_ROWS_PER_SOURCE * Read::ALL.len() as u32,
            ..CollectionBudget::default()
        },
        admission: RecipeAdmission::Unqualified,
    };
    let mut followup = RecipeDescriptor {
        id: "clickhouse.recorded-execution".into(),
        version: 5,
        purpose: RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution),
        budget: CollectionBudget {
            max_queries: IDENTITY_READS + 4,
            max_snapshot_rows: 1 + 2 * MAX_ROWS_PER_SOURCE + followup::MAX_RETENTION_PARTS,
            ..baseline.budget.clone()
        },
        ..baseline.clone()
    };
    baseline.admission = RecipeAdmission::BuiltinSafety(Box::new(crate::safety::policy(&baseline)));
    followup.admission = RecipeAdmission::BuiltinSafety(Box::new(crate::safety::policy(&followup)));
    let activity = activity::recipe(RecipePurpose::Baseline);
    let current = activity::recipe(RecipePurpose::Investigation);
    vec![baseline, followup, activity, current, node::recipe()]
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
        Some(focus) => followup::required_queries(focus),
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
        Identity::read(&self.client).await
    }
}
#[derive(Default)]
struct Captured {
    records: Vec<TelemetryRecord>,
    sources: Vec<StateSourceCoverage>,
}
impl Captured {
    fn add(&mut self, source: &str, rows: Vec<ClickHouseObservation>, complete: bool) -> Result<()> {
        self.sources.push(StateSourceCoverage::observed(source.into(), rows.len() as u32, complete));
        for point in rows {
            if !point.is_valid() || point.source_name() != source {
                return Err(CollectionStop::InvalidPage.error());
            }
            self.records.push(TelemetryRecord::Operational(culprit_core::Observation::sample(
                source,
                point.identity().key()?,
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
                    culprit_core::facts::ClickhouseFact::Observation(Box::new(point)),
                )),
            )));
        }
        Ok(())
    }
    fn skipped(&mut self, source: &str, stop: CollectionStop) {
        self.sources.push(StateSourceCoverage::unavailable(source.into(), stop.error().code, Some(stop)));
    }
    fn unavailable(&mut self, client: &Client, source: &str, error: Error) -> Result<()> {
        if client.shutdown() == SourceShutdown::Unconfirmed
            || !matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::QueryFailed | ErrorCode::Unsupported)
            || error.detail.is_some()
        {
            return Err(error);
        }
        self.sources.push(StateSourceCoverage::unavailable(source.into(), error.code, None));
        Ok(())
    }
}
impl Reader {
    async fn baseline(&mut self, owner: &Identity, window: &Window, budget: &CollectionBudget) -> Result<Captured> {
        let mut out = Captured::default();
        let row_limit = budget.max_snapshot_rows;
        let available_reads = Read::ALL.len().min((budget.max_queries - IDENTITY_READS - 1) as usize);
        for (index, &read) in Read::ALL.iter().enumerate() {
            if index >= available_reads {
                out.skipped(read.source().name, CollectionStop::QueryLimit);
                continue;
            }
            let remaining = row_limit.saturating_sub(out.records.len() as u32);
            let limit = MAX_ROWS_PER_SOURCE.min(remaining / (available_reads + 1 - index) as u32);
            let source = read.source().name;
            self.queries += 1;
            match read.capture(&self.client, owner, window, limit).await {
                Ok(capture) => out.add(source, capture.rows, capture.complete)?,
                Err(error) => out.unavailable(&self.client, source, error)?,
            }
        }
        let remaining = MAX_ROWS_PER_SOURCE.min(row_limit.saturating_sub(out.records.len() as u32));
        self.queries += 1;
        match crate::workload::archive(&self.client, owner, window, remaining).await {
            Ok(capture) => out.add(source_id::CLICKHOUSE_QUERY_FAMILIES, capture.rows, capture.complete)?,
            Err(error) => out.unavailable(&self.client, source_id::CLICKHOUSE_QUERY_FAMILIES, error)?,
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
        Ok(FrozenObservation {
            description: CollectionDescription {
                partition: SourcePartition::Target,
                target: CollectionTarget::Database(target),
                source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
                continuity: SourceContinuity::Unverified,
                observation,
            },
            records,
        })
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
        self.client.shutdown()
    }
}
